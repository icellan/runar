# frozen_string_literal: true

# Python format parser (.runar.py) for the Runar compiler.
#
# Ported from compilers/python/runar_compiler/frontend/parser_python.py
# and packages/runar-compiler/src/passes/01-parse-python.ts.
# Hand-written tokenizer with INDENT/DEDENT tokens + recursive descent parser.
#
# Python syntax conventions used in Runar contracts:
#   - `class Foo(SmartContract):` / `class Foo(StatefulSmartContract):`
#   - `@public` decorator for public methods
#   - `self.prop` for property access (maps to `this.prop`)
#   - `def __init__(self, param: Type): super().__init__(param)` for constructor
#   - `assert_(condition)` or `assert condition` for assertions
#   - `and`/`or`/`not` for boolean operators -> `&&`/`||`/`!`
#   - `//` for integer division -> `/` in AST (OP_DIV)
#   - snake_case names converted to camelCase in AST
#   - `Readonly[T]` for readonly properties in stateful contracts
#   - `for i in range(n):` for bounded loops
#   - `b'\xde\xad'` hex byte string literals

require "set"
require_relative "ast_nodes"
require_relative "diagnostic"
require_relative "parse_result"
require_relative "identifier_collision"
require_relative "input_limits"
require_relative "sighash_directive"

module RunarCompiler
  module Frontend
    # -----------------------------------------------------------------------
    # Namespaced token constants for the Python parser
    # -----------------------------------------------------------------------

    module PythonTokens
      TOK_EOF         = 0
      TOK_IDENT       = 1
      TOK_NUMBER      = 2
      TOK_STRING      = 3
      TOK_HEXSTRING   = 4
      TOK_LPAREN      = 5   # (
      TOK_RPAREN      = 6   # )
      TOK_LBRACKET    = 7   # [
      TOK_RBRACKET    = 8   # ]
      TOK_COMMA       = 9   # ,
      TOK_DOT         = 10  # .
      TOK_COLON       = 11  # :
      TOK_EQ          = 12  # =
      TOK_EQEQ        = 13  # ==
      TOK_BANGEQ       = 14  # !=
      TOK_LT          = 15  # <
      TOK_LTEQ        = 16  # <=
      TOK_GT          = 17  # >
      TOK_GTEQ        = 18  # >=
      TOK_PLUS        = 19  # +
      TOK_MINUS       = 20  # -
      TOK_STAR        = 21  # *
      TOK_SLASH       = 22  # /
      TOK_PERCENT     = 23  # %
      TOK_TILDE       = 24  # ~
      TOK_AMP         = 25  # &
      TOK_PIPE        = 26  # |
      TOK_CARET       = 27  # ^
      TOK_AMPAMP      = 28  # && (mapped from 'and')
      TOK_PIPEPIPE    = 29  # || (mapped from 'or')
      TOK_BANG        = 30  # ! (mapped from 'not')
      TOK_PLUSEQ      = 31  # +=
      TOK_MINUSEQ     = 32  # -=
      TOK_STAREQ      = 33  # *=
      TOK_SLASHEQ     = 34  # /=
      TOK_PERCENTEQ   = 35  # %=
      TOK_AT          = 36  # @
      TOK_SLASHSLASH  = 37  # //
      TOK_SLASHSLASHEQ = 38 # //=
      TOK_STARSTAR    = 39  # **
      TOK_ARROW       = 40  # ->
      TOK_LSHIFT      = 41  # <<
      TOK_RSHIFT      = 42  # >>
      TOK_INDENT      = 43
      TOK_DEDENT      = 44
      TOK_NEWLINE     = 45

      # N-053: the non-name tokens that can begin an expression (mirrors the
      # TS reference's PY_EXPRESSION_START), the keywords the TS reference
      # lexes as their own tokens that begin neither a statement form nor an
      # expression, and the source text of tokens that have none.
      PY_EXPR_START_KINDS = [
        TOK_NUMBER, TOK_STRING, TOK_HEXSTRING, TOK_LPAREN, TOK_LBRACKET,
        TOK_MINUS, TOK_TILDE, TOK_BANG
      ].freeze
      PY_NON_EXPR_KEYWORDS = %w[class def elif else in range from import].freeze
      PY_TOKEN_NAMES = {
        TOK_INDENT => "INDENT", TOK_DEDENT => "DEDENT", TOK_NEWLINE => "NEWLINE", TOK_EOF => "eof"
      }.freeze
    end

    # A single token produced by the Python tokenizer.
    PythonToken = Struct.new(:kind, :value, :line, :col, keyword_init: true)

    # -----------------------------------------------------------------------
    # Name conversion: Python snake_case -> camelCase
    # -----------------------------------------------------------------------

    PY_SPECIAL_NAMES = {
      "assert_"                      => "assert",
      "__init__"                     => "constructor",
      "check_sig"                    => "checkSig",
      "check_multi_sig"              => "checkMultiSig",
      "check_preimage"               => "checkPreimage",
      "verify_wots"                  => "verifyWOTS",
      "verify_wots_plus"             => "verifyWOTSPlus",
      "verify_slh_dsa_sha2_128s"     => "verifySLHDSA_SHA2_128s",
      "verify_slh_dsa_sha2_128f"     => "verifySLHDSA_SHA2_128f",
      "verify_slh_dsa_sha2_192s"     => "verifySLHDSA_SHA2_192s",
      "verify_slh_dsa_sha2_192f"     => "verifySLHDSA_SHA2_192f",
      "verify_slh_dsa_sha2_256s"     => "verifySLHDSA_SHA2_256s",
      "verify_slh_dsa_sha2_256f"     => "verifySLHDSA_SHA2_256f",
      "verify_rabin_sig"             => "verifyRabinSig",
      # NIST EC curves -- snake_case forms used in Python contracts.
      "verify_ecdsa_p256"            => "verifyECDSA_P256",
      "verify_ecdsa_p384"            => "verifyECDSA_P384",
      "ec_add"                       => "ecAdd",
      "ec_mul"                       => "ecMul",
      "ec_mul_gen"                   => "ecMulGen",
      "ec_negate"                    => "ecNegate",
      "ec_on_curve"                  => "ecOnCurve",
      "ec_mod_reduce"                => "ecModReduce",
      "ec_encode_compressed"         => "ecEncodeCompressed",
      "ec_make_point"                => "ecMakePoint",
      "ec_point_x"                   => "ecPointX",
      "ec_point_y"                   => "ecPointY",
      "add_output"                   => "addOutput",
      "add_raw_output"               => "addRawOutput",
      "add_data_output"              => "addDataOutput",
      "get_state_script"             => "getStateScript",
      "extract_locktime"             => "extractLocktime",
      "extract_output_hash"          => "extractOutputHash",
      "extract_sequence"             => "extractSequence",
      "extract_version"              => "extractVersion",
      "extract_amount"               => "extractAmount",
      "extract_hash_prevouts"        => "extractHashPrevouts",
      "extract_hash_sequence"        => "extractHashSequence",
      "extract_outpoint"             => "extractOutpoint",
      "extract_script_code"          => "extractScriptCode",
      "extract_input_index"          => "extractInputIndex",
      "extract_sig_hash_type"        => "extractSigHashType",
      "extract_outputs"              => "extractOutputs",
      "mul_div"                      => "mulDiv",
      "percent_of"                   => "percentOf",
      "reverse_bytes"                => "reverseBytes",
      "safe_div"                     => "safediv",
      "safe_mod"                     => "safemod",
      "sha256"                       => "sha256",
      "ripemd160"                    => "ripemd160",
      "hash160"                      => "hash160",
      "hash256"                      => "hash256",
      "num2bin"                      => "num2bin",
      "bin2num"                      => "bin2num",
      "log2"                         => "log2",
      "div_mod"                      => "divmod",
      # 'to' collapses to the digit '2', which no mechanical rule produces.
      "int_to_str"                   => "int2str",
      # The all-caps PKH token does not survive snake -> camel either
      # (it would come back as requireOutputP2pkh).
      "require_output_p2pkh"         => "requireOutputP2PKH",
      "to_byte_string"               => "toByteString",
      "EC_P"                         => "EC_P",
      "EC_N"                         => "EC_N",
      "EC_G"                         => "EC_G",
    }.freeze

    PY_PASSTHROUGH_NAMES = Set.new(%w[
      bool abs min max len pow cat within safediv safemod clamp sign sqrt
      gcd divmod log2 substr
    ]).freeze

    def self.py_convert_name(name)
      return PY_SPECIAL_NAMES[name] if PY_SPECIAL_NAMES.key?(name)

      # No underscores -> return as-is
      return name unless name.include?("_")

      # Dunder names
      if name.start_with?("__") && name.end_with?("__")
        return name
      end

      # Strip trailing underscore (e.g. sum_ -> sum, assert_ -> assert)
      if name.end_with?("_") && name != "_"
        name = name.chomp("_")
        return PY_SPECIAL_NAMES[name + "_"] if PY_SPECIAL_NAMES.key?(name + "_")
      end

      # Strip leading single underscore for private methods
      stripped = name
      if stripped.start_with?("_") && !stripped.start_with?("__")
        stripped = stripped[1..]
      end

      # General snake_case to camelCase. `-1` keeps trailing empty fields:
      # without it `tmp__` (-> `tmp_` after the strip above) split to ["tmp"]
      # and came back as `tmp_`, where the reference and the other five tiers
      # say `tmp` (F-017).
      parts = stripped.split("_", -1)
      return stripped if parts.length <= 1

      result = parts[0]
      parts[1..].each do |part|
        next if part.empty?

        result += part[0].upcase + part[1..]
      end
      result
    end

    # -----------------------------------------------------------------------
    # Byte string helpers
    # -----------------------------------------------------------------------

    # F-203: the single-character escapes CPython defines for bytes and str.
    PY_SIMPLE_ESCAPES = {
      "\\" => 0x5c, "'" => 0x27, '"' => 0x22, "a" => 0x07, "b" => 0x08,
      "f" => 0x0c, "n" => 0x0a, "r" => 0x0d, "t" => 0x09, "v" => 0x0b
    }.freeze

    def self.py_octal?(c)
      !c.nil? && c >= "0" && c <= "7"
    end

    def self.py_hex_digit?(c)
      !c.nil? && c.match?(/\A[0-9a-fA-F]\z/)
    end

    # F-203: decode the body of a .runar.py quoted literal (the text between
    # the quotes) the way CPython decodes a bytes (`bytes` true) or str
    # literal — the TS reference's decodePyLiteral. Returns
    # [decoded text, bytes as hex (meaningful for bytes only), first refusal or
    # nil]. A body ending in a lone backslash only arises for an unterminated
    # literal, already refused; it is dropped. \xHH keeps its two hex digits
    # verbatim in the hex so the literal's spelling reaches the IR unchanged.
    def self.decode_py_literal(body, bytes)
      # Decoded values >= 0x80 must join the text in an encoding that can hold
      # them whether the source was read as UTF-8 or as raw bytes.
      enc = body.encoding == Encoding::UTF_8 ? Encoding::UTF_8 : Encoding::ASCII_8BIT
      text = String.new(encoding: enc)
      hex = +""
      push = lambda do |v|
        text << v.chr(enc)
        hex << format("%02x", v)
      end
      i = 0
      while i < body.length
        c = body[i]
        return [text, hex, PY_BYTES_NON_ASCII] if bytes && c.ord >= 0x80
        if c != "\\"
          text << (enc == Encoding::UTF_8 ? c : c.b)
          hex << format("%02x", c.ord) if bytes
          i += 1
          next
        end
        break if i + 1 >= body.length

        e = body[i + 1]
        simple = PY_SIMPLE_ESCAPES[e]
        if simple
          push.call(simple)
          i += 2
          next
        end
        if py_octal?(e)
          j = i + 1
          j += 1 while j < body.length && j < i + 4 && py_octal?(body[j])
          v = body[(i + 1)...j].to_i(8)
          return [text, hex, Frontend.invalid_escape_sequence_message(body[i...j])] if v > 0xff

          push.call(v)
          i = j
          next
        end
        if e == "x"
          unless py_hex_digit?(body[i + 2]) && py_hex_digit?(body[i + 3])
            return [text, hex, Frontend.invalid_escape_sequence_message("\\x")]
          end

          text << body[(i + 2), 2].to_i(16).chr(enc)
          hex << body[(i + 2), 2]
          i += 4
          next
        end
        return [text, hex, PY_BYTES_NON_ASCII] if bytes && e.ord >= 0x80

        # Anything else — including str's \N{..}, \u and \U, which the
        # surface does not support — is refused.
        return [text, hex, Frontend.invalid_escape_sequence_message("\\" + e)]
      end
      [text, hex, nil]
    end

    # -----------------------------------------------------------------------
    # Type mapping
    # -----------------------------------------------------------------------

    PY_TYPE_MAP = {
      "int"             => "bigint",
      "Int"             => "bigint",
      "Bigint"          => "bigint",
      "bigint"          => "bigint",
      "bool"            => "boolean",
      "Bool"            => "boolean",
      "boolean"         => "boolean",
      "bytes"           => "ByteString",
      "ByteString"      => "ByteString",
      "PubKey"          => "PubKey",
      "Sig"             => "Sig",
      "Sha256"          => "Sha256",
      "Sha256Digest"    => "Sha256",
      "Ripemd160"       => "Ripemd160",
      "Addr"            => "Addr",
      "SigHashPreimage" => "SigHashPreimage",
      "RabinSig"        => "RabinSig",
      "RabinPubKey"     => "RabinPubKey",
      "Point"           => "Point",
    }.freeze

    def self.py_parse_type_name(name)
      mapped = PY_TYPE_MAP[name]
      mapped = name if mapped.nil?
      if primitive_type?(mapped)
        return PrimitiveType.new(name: mapped)
      end

      CustomType.new(name: mapped)
    end

    # -----------------------------------------------------------------------
    # Tokenizer with INDENT/DEDENT
    #
    # Processes source line-by-line (like the TypeScript reference).
    # Significant whitespace at line starts produces INDENT/DEDENT tokens.
    # NEWLINE tokens are emitted at the end of each significant line.
    # -----------------------------------------------------------------------

    # F-0216: the index of the closing triple quote at or after `from`, or nil. A
    # backslash escapes the next character, so an escaped quote never closes the
    # string (CPython); one at the end of the line escapes the line break.
    def self.find_triple_close(line, quote, from)
      i = from
      while i < line.length
        if line[i] == "\\"
          i += 1
        elsif line[i, 3] == quote
          return i
        end
        i += 1
      end
      nil
    end

    # F-0185: only whitespace or a `#` comment may follow a closing triple
    # quote on its line. The tokenizer skips such lines whole, so any code
    # there would otherwise be dropped silently (e.g. `"""doc"""; assert_(...)`).
    # `after_close` is the 0-based index just past the closing quotes.
    # Whitespace here is ' ' and "\t" only (the same set in every tier); any
    # other character, Unicode spaces included, is refused.
    def self.refuse_code_after_close(line, after_close, lex, file_name, line_num)
      col = after_close
      col += 1 while col < line.length && (line[col] == " " || line[col] == "\t")
      return if col >= line.length || line[col] == "#"

      lex << Frontend.lex_error(PY_STATEMENT_LINE_BREAK, file_name, line_num, col)
    end

    def self.tokenize_python(source, lex = [], file_name = "")
      tokens = []
      # X-0006: a lone CR (not followed by LF) is a line break, as in CPython
      # and the Go, Python, Zig and Java tiers. Splitting on "\n" alone let a
      # lone CR extend a `#` comment over the next statement, which was then
      # dropped. LF and CRLF sources are unchanged by this rewrite.
      source = source.gsub(/\r(?!\n)/, "\n") if source.include?("\r")
      lines = source.split("\n", -1)
      indent_stack = [0]
      paren_depth = 0
      in_triple_quote = nil
      triple_start = nil # F-011: [line, col] of the open triple-quoted string

      lines.each_with_index do |raw_line, line_idx|
        line_num = line_idx + 1
        line = raw_line.chomp("\r")

        # If inside a multi-line triple-quoted string, skip until closing
        if in_triple_quote
          close_at = find_triple_close(line, in_triple_quote, 0)
          if close_at
            refuse_code_after_close(line, close_at + 3, lex, file_name, line_num)
            in_triple_quote = nil
          end
          next
        end

        # Skip blank and comment-only lines
        stripped = line.lstrip
        next if stripped.empty? || stripped.start_with?("#")

        # Skip standalone triple-quoted docstrings
        if stripped.start_with?('"""') || stripped.start_with?("'''")
          quote = stripped[0, 3]
          close_idx = find_triple_close(stripped, quote, 3)
          if close_idx.nil?
            in_triple_quote = quote
            triple_start = [line_num, line.length - stripped.length + 1]
          else
            refuse_code_after_close(line, line.length - stripped.length + close_idx + 3, lex, file_name, line_num)
          end
          next
        end

        # Compute indent level (only outside parens)
        if paren_depth == 0
          indent = 0
          line.each_char do |c|
            break unless c == " " || c == "\t"

            if c == " "
              indent += 1
            else
              indent += 4
            end
          end

          if indent > indent_stack.last
            indent_stack.push(indent)
            tokens << PythonToken.new(kind: PythonTokens::TOK_INDENT, value: "", line: line_num, col: 0)
          elsif indent < indent_stack.last
            while indent_stack.length > 1 && indent_stack.last > indent
              indent_stack.pop
              tokens << PythonToken.new(kind: PythonTokens::TOK_DEDENT, value: "", line: line_num, col: 0)
            end
          end
        end

        # Tokenize content of this line
        pos = line.length - stripped.length

        while pos < line.length
          ch = line[pos]
          col = pos

          # Whitespace within line
          if ch == " " || ch == "\t"
            pos += 1
            next
          end

          # Comment
          if ch == "#"
            break
          end

          # Decorators @
          if ch == "@"
            pos += 1
            tokens << PythonToken.new(kind: PythonTokens::TOK_AT, value: "@", line: line_num, col: col)
            next
          end

          # Byte string literals: b'...' or b"..."
          if ch == "b" && pos + 1 < line.length && (line[pos + 1] == "'" || line[pos + 1] == '"')
            quote = line[pos + 1]
            pos += 2
            start = pos
            while pos < line.length && line[pos] != quote
              pos += 1 if line[pos] == "\\"
              pos += 1
            end
            val = line[start...pos]
            # F-011: a single-line literal that reaches the line break is
            # unterminated; it must never run on into the next line.
            if pos < line.length
              pos += 1
            else
              lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, line_num, col)
            end
            # F-203: escapes decode as in CPython.
            _text, hex_val, err = decode_py_literal(val, true)
            lex << Frontend.lex_error(err, file_name, line_num, col) if err
            tokens << PythonToken.new(kind: PythonTokens::TOK_HEXSTRING, value: hex_val, line: line_num, col: col)
            next
          end

          # String literals
          if ch == "'" || ch == '"'
            # Triple-quote
            if pos + 2 < line.length && line[pos + 1] == ch && line[pos + 2] == ch
              triple = ch * 3
              pos += 3
              close_idx = find_triple_close(line, triple, pos)
              if close_idx
                pos = close_idx + 3
              else
                in_triple_quote = triple
                triple_start = [line_num, col]
                break
              end
              next
            end
            # Single-quote string
            quote = ch
            pos += 1
            start = pos
            while pos < line.length && line[pos] != quote
              pos += 1 if line[pos] == "\\"
              pos += 1
            end
            body = line[start...pos]
            if pos < line.length
              pos += 1
            else
              lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, line_num, col) # F-011
            end
            # F-203: a str literal decodes the same escapes as CPython does.
            val, _hex, err = decode_py_literal(body, false)
            lex << Frontend.lex_error(err, file_name, line_num, col) if err
            tokens << PythonToken.new(kind: PythonTokens::TOK_STRING, value: val, line: line_num, col: col)
            next
          end

          # Three-character operators: //=
          if pos + 2 < line.length && line[pos, 3] == "//="
            tokens << PythonToken.new(kind: PythonTokens::TOK_SLASHSLASHEQ, value: "//=", line: line_num, col: col)
            pos += 3
            next
          end

          # Two-character operators: **
          if ch == "*" && pos + 1 < line.length && line[pos + 1] == "*"
            tokens << PythonToken.new(kind: PythonTokens::TOK_STARSTAR, value: "**", line: line_num, col: col)
            pos += 2
            next
          end

          # Two-character operator: //
          if ch == "/" && pos + 1 < line.length && line[pos + 1] == "/"
            tokens << PythonToken.new(kind: PythonTokens::TOK_SLASHSLASH, value: "//", line: line_num, col: col)
            pos += 2
            next
          end

          # Other two-character operators
          if pos + 1 < line.length
            two = line[pos, 2]
            two_kind = case two
                       when "==" then PythonTokens::TOK_EQEQ
                       when "!=" then PythonTokens::TOK_BANGEQ
                       when "<=" then PythonTokens::TOK_LTEQ
                       when ">=" then PythonTokens::TOK_GTEQ
                       when "+=" then PythonTokens::TOK_PLUSEQ
                       when "-=" then PythonTokens::TOK_MINUSEQ
                       when "*=" then PythonTokens::TOK_STAREQ
                       when "/=" then PythonTokens::TOK_SLASHEQ
                       when "%=" then PythonTokens::TOK_PERCENTEQ
                       when "->" then PythonTokens::TOK_ARROW
                       when "<<" then PythonTokens::TOK_LSHIFT
                       when ">>" then PythonTokens::TOK_RSHIFT
                       end

            if two_kind
              tokens << PythonToken.new(kind: two_kind, value: two, line: line_num, col: col)
              pos += 2
              next
            end
          end

          # Parentheses (track depth)
          if ch == "("
            paren_depth += 1
            tokens << PythonToken.new(kind: PythonTokens::TOK_LPAREN, value: "(", line: line_num, col: col)
            pos += 1
            next
          end
          if ch == ")"
            paren_depth = [0, paren_depth - 1].max
            tokens << PythonToken.new(kind: PythonTokens::TOK_RPAREN, value: ")", line: line_num, col: col)
            pos += 1
            next
          end
          if ch == "["
            paren_depth += 1
            tokens << PythonToken.new(kind: PythonTokens::TOK_LBRACKET, value: "[", line: line_num, col: col)
            pos += 1
            next
          end
          if ch == "]"
            paren_depth = [0, paren_depth - 1].max
            tokens << PythonToken.new(kind: PythonTokens::TOK_RBRACKET, value: "]", line: line_num, col: col)
            pos += 1
            next
          end

          # Single-character tokens
          single_kind = case ch
                        when "," then PythonTokens::TOK_COMMA
                        when "." then PythonTokens::TOK_DOT
                        when ":" then PythonTokens::TOK_COLON
                        when "+" then PythonTokens::TOK_PLUS
                        when "-" then PythonTokens::TOK_MINUS
                        when "*" then PythonTokens::TOK_STAR
                        when "/" then PythonTokens::TOK_SLASH
                        when "%" then PythonTokens::TOK_PERCENT
                        when "<" then PythonTokens::TOK_LT
                        when ">" then PythonTokens::TOK_GT
                        when "=" then PythonTokens::TOK_EQ
                        when "&" then PythonTokens::TOK_AMP
                        when "|" then PythonTokens::TOK_PIPE
                        when "^" then PythonTokens::TOK_CARET
                        when "~" then PythonTokens::TOK_TILDE
                        when "!" then PythonTokens::TOK_BANG
                        end

          if single_kind
            tokens << PythonToken.new(kind: single_kind, value: ch, line: line_num, col: col)
            pos += 1
            next
          end

          # Numbers (F-026): the whole glued [0-9A-Za-z_] run is one literal.
          if ch >= "0" && ch <= "9"
            pos, num_str, = IntLiteral.lex_number("py", line, pos, lex, file_name, line_num, col)
            tokens << PythonToken.new(kind: PythonTokens::TOK_NUMBER, value: num_str, line: line_num, col: col)
            next
          end

          # Identifiers and keywords
          if (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch == "_"
            start = pos
            while pos < line.length && ((line[pos] >= "a" && line[pos] <= "z") ||
                                        (line[pos] >= "A" && line[pos] <= "Z") ||
                                        (line[pos] >= "0" && line[pos] <= "9") ||
                                        line[pos] == "_")
              pos += 1
            end
            word = line[start...pos]

            case word
            when "and"
              tokens << PythonToken.new(kind: PythonTokens::TOK_AMPAMP, value: "and", line: line_num, col: col)
            when "or"
              tokens << PythonToken.new(kind: PythonTokens::TOK_PIPEPIPE, value: "or", line: line_num, col: col)
            when "not"
              tokens << PythonToken.new(kind: PythonTokens::TOK_BANG, value: "not", line: line_num, col: col)
            else
              tokens << PythonToken.new(kind: PythonTokens::TOK_IDENT, value: word, line: line_num, col: col)
            end
            next
          end

          # N-033: a character the TS reference does not tokenize (`;`, `{`,
          # `}`, `$`, `?`, ...) is refused, never skipped.
          lex << Frontend.lex_error("Unexpected character '#{ch}'", file_name, line_num, col)
          pos += 1
        end

        # Emit NEWLINE at end of significant line (only outside parens)
        if paren_depth == 0
          tokens << PythonToken.new(kind: PythonTokens::TOK_NEWLINE, value: "", line: line_num, col: line.length)
        end
      end

      # F-011: a triple-quoted string still open at end of file swallowed
      # every line after it; refuse it instead.
      if in_triple_quote
        lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, triple_start[0], triple_start[1])
      end

      # Emit remaining DEDENTs
      while indent_stack.length > 1
        indent_stack.pop
        tokens << PythonToken.new(kind: PythonTokens::TOK_DEDENT, value: "", line: lines.length, col: 0)
      end

      tokens << PythonToken.new(kind: PythonTokens::TOK_EOF, value: "", line: lines.length + 1, col: 0)
      tokens
    end

    # -----------------------------------------------------------------------
    # Parser
    # -----------------------------------------------------------------------

    class PythonParser
      include InputLimits::NestingCounter

      include PythonTokens

      INT64_MAX = 9_223_372_036_854_775_807
      INT64_MIN = -9_223_372_036_854_775_808

      def initialize(file_name)
        @file_name = file_name
        @tokens = []
        @pos = 0
        @errors = []
        # F-0916: the first `<`-class operator of the comparison parsed last.
        @last_relational = nil
        # N-046: the locals already bound in the current method, so a later
        # `name = expr` of one of them is emitted as an AssignmentStmt, not a
        # fresh VariableDeclStmt. Python is function-scoped, so rebinding an
        # existing local inside a loop body or an if-arm IS an assignment; ANF
        # lowering alpha-renames a VariableDeclStmt that reuses an enclosing
        # binding's name. Snapshot/restored around if-branches and loop bodies
        # exactly as the Ruby parser's @declared_locals.
        @declared_locals = Set.new
        # F-0035: the current method's parameters (AST names), and the
        # statement-list nesting (1 is the method body itself).
        @method_params = Set.new
        # F-0428 (round 2): every `for` loop variable of the class (AST name,
        # source spelling, location), checked against the property names once
        # the whole class is parsed.
        @loop_vars = []
        @block_depth = 0
      end

      # N-046: `name = init` is an assignment when the method already bound
      # +name+, otherwise a declaration.
      def bind_local(name, raw_name, type, init, location)
        if @declared_locals.include?(name)
          return AssignmentStmt.new(target: Identifier.new(name: name), value: init, source_location: location)
        end
        # F-0035: a block-local declaration that shadows a parameter is refused.
        if @block_depth > 1 && @method_params.include?(name)
          @errors << Diagnostic.new(message: Frontend.parameter_rebind_in_block_message(raw_name),
                                    severity: Severity::ERROR, loc: location)
        end
        @declared_locals.add(name)
        VariableDeclStmt.new(name: name, type: type, mutable: true, init: init, source_location: location)
      end

      attr_accessor :tokens, :pos, :errors

      # F-017: (source spelling, Rúnar name) of every declared identifier.
      attr_reader :declared

      # Convert a DECLARED identifier and record it for the F-017 collision
      # rule (see identifier_collision.rb).
      def declare(raw)
        name = Frontend.py_convert_name(raw)
        (@declared ||= []) << [raw, name]
        name
      end

      # -- Error helpers ----------------------------------------------------

      def add_error(msg)
        @errors << Diagnostic.new(message: msg, severity: Severity::ERROR)
      end

      # -- Token helpers ----------------------------------------------------

      def peek
        return @tokens[@pos] if @pos < @tokens.length

        PythonToken.new(kind: TOK_EOF, value: "", line: 0, col: 0)
      end

      def advance
        tok = peek
        @pos += 1 if @pos < @tokens.length
        tok
      end

      def expect(kind)
        tok = advance
        if tok.kind != kind
          add_error("line #{tok.line}: expected token kind #{kind}, got #{tok.kind} (#{tok.value.inspect})")
        end
        tok
      end

      def check(kind)
        peek.kind == kind
      end

      def check_ident(value)
        peek.kind == TOK_IDENT && peek.value == value
      end

      def match_tok(kind)
        if check(kind)
          advance
          return true
        end
        false
      end

      def match_ident(value)
        if check_ident(value)
          advance
          return true
        end
        false
      end

      def loc
        tok = peek
        SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)
      end

      def peek_next
        return @tokens[@pos + 1] if @pos + 1 < @tokens.length

        PythonToken.new(kind: TOK_EOF, value: "", line: 0, col: 0)
      end

      def skip_newlines
        advance while check(TOK_NEWLINE)
      end

      # -- Top-level parsing ------------------------------------------------

      def parse_contract
        skip_newlines

        # Skip import lines: `from runar import ...` or `import ...`
        while check_ident("from") || check_ident("import")
          parse_import_line
          skip_newlines
        end

        # Parse class
        parse_class
      end

      def parse_import_line
        if check_ident("from")
          advance # 'from'
          skip_imported_names
        elsif check_ident("import")
          advance
          skip_imported_names
        end
        skip_newlines
      end

      # Skip the rest of an import line, refusing any alias on it (F-0427).
      def skip_imported_names
        until check(TOK_NEWLINE) || check(TOK_EOF)
          if check_ident("as") && Frontend.py_import_alias_renames?(@tokens[@pos - 1].value.to_s, peek_next.value.to_s)
            add_error("line #{peek.line}: #{Frontend::PY_IMPORT_ALIAS}")
          end
          advance
        end
      end

      # -- Class parsing ----------------------------------------------------

      def parse_class
        skip_newlines

        unless check_ident("class")
          add_error("Expected class declaration")
          raise "Expected class declaration"
        end
        advance # 'class'

        name_tok = expect(TOK_IDENT)
        contract_name = name_tok.value

        expect(TOK_LPAREN)
        parent_tok = expect(TOK_IDENT)
        parent_class = parent_tok.value
        expect(TOK_RPAREN)
        expect(TOK_COLON)
        skip_newlines
        expect(TOK_INDENT)
        skip_newlines

        unless %w[SmartContract StatefulSmartContract UnsafeSmartContract].include?(parent_class)
          add_error("unknown parent class: '#{parent_class}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract")
          raise "unknown parent class: '#{parent_class}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract"
        end

        properties = []
        methods = []
        constructor = nil

        while !check(TOK_DEDENT) && !check(TOK_EOF)
          skip_newlines
          break if check(TOK_DEDENT) || check(TOK_EOF)

          # `pass` is a valid (empty) class-body statement.
          if check_ident("pass")
            advance
            expect_statement_end
            next
          end

          # Decorators
          # F-0425: any decorator but these is refused, not dropped: a
          # misspelled `@public` made the method private, so the script lost
          # that spending path. The last two have their own refusal (N-050).
          decorators = []
          unknown = []
          sighash_specs = []
          while check(TOK_AT)
            advance # '@'
            dec_loc = loc
            dec_name = advance.value
            decorators << dec_name
            unless %w[public staticmethod classmethod].include?(dec_name)
              unknown << Diagnostic.new(message: "unsupported decorator @#{dec_name} (expected @public)",
                                        severity: Severity::ERROR, loc: dec_loc)
            end
            # N-093: `@public(sighash="FLAGS")` is the native spelling of the
            # `@sighash` directive.
            sighash_specs.concat(parse_public_decorator_args) if dec_name == "public" && check(TOK_LPAREN)
            skip_newlines
          end

          # Method definition
          if check_ident("def")
            method = parse_method_def(decorators, sighash_specs)
            if method.name == "constructor"
              add_error("duplicate constructor") if constructor
              constructor = method # N-303: decorators on __init__ are ignored.
            else
              @errors.concat(unknown)
              methods << method
            end
            skip_newlines
            next
          end
          add_error("line #{peek.line}: expected 'def' after @#{decorators.last} decorator") unless decorators.empty?

          # Property: name: Type
          if check(TOK_IDENT)
            prop = parse_property(parent_class)
            if prop
              properties << prop
            end
            skip_newlines
            next
          end

          # N-033: any other token is refused, never skipped.
          refuse_class_body_token
        end

        match_tok(TOK_DEDENT)

        # N-410: nothing but blank lines may follow the class (N-004 did this
        # for .runar.rb); a method or class after it used to be dropped unread.
        skip_newlines
        unless check(TOK_EOF)
          trailing = peek
          text = PY_TOKEN_NAMES.fetch(trailing.kind, trailing.value)
          @errors << Frontend.lex_error(Frontend.unexpected_token_after_class_message(text), @file_name, trailing.line, trailing.col)
        end

        # F-0428 (round 2): a loop variable named like a property (a bare
        # name that is not a local reads the property on this surface).
        prop_names = properties.map(&:name)
        @loop_vars.each do |name, raw, loc|
          next unless prop_names.include?(name)

          @errors << Diagnostic.new(message: Frontend.loop_variable_rebind_message(raw),
                                    severity: Severity::ERROR, loc: loc)
        end

        # Auto-generate constructor if not provided
        constructor ||= auto_generate_constructor(properties)

        ContractNode.new(
          name: contract_name,
          parent_class: parent_class,
          properties: properties,
          constructor: constructor,
          methods: methods,
          source_file: @file_name
        )
      end

      # -- Property parsing --------------------------------------------------

      # N-033: a class-body token that begins no property, method, decorator
      # or `pass` is refused at that token (N-004's diagnostic), and the rest
      # of its line is skipped.
      def refuse_class_body_token
        tok = advance
        text = tok.kind == TOK_INDENT ? "INDENT" : tok.value
        @errors << Frontend.lex_error(Frontend.unexpected_class_body_token_message(text), @file_name, tok.line, tok.col)
        advance until check(TOK_NEWLINE) || check(TOK_DEDENT) || check(TOK_EOF)
      end

      def parse_property(parent_class)
        location = loc
        name_tok = advance
        raw_name = name_tok.value

        unless check(TOK_COLON)
          # N-033: not a property — a stray identifier line is refused.
          @pos -= 1
          refuse_class_body_token
          return nil
        end
        advance # ':'

        # Parse type (possibly Readonly[T]). N-093: `EmbedAlways[T]` is the
        # native spelling of the `@embedAlways` directive; the two wrappers
        # compose in either order.
        is_readonly = false
        embed_always = false
        wrappers = 0
        while check_ident("Readonly") || check_ident("EmbedAlways")
          if advance.value == "Readonly"
            is_readonly = true
          else
            embed_always = true
          end
          expect(TOK_LBRACKET)
          wrappers += 1
        end
        type_node = parse_type
        wrappers.times { expect(TOK_RBRACKET) }

        # In stateless contracts (SmartContract and UnsafeSmartContract), all
        # properties are readonly.
        is_readonly = true if parent_class == "SmartContract" || parent_class == "UnsafeSmartContract"

        # Check for initializer: = value
        initializer = nil
        if check(TOK_EQ)
          advance # '='
          initializer = parse_expression
        end

        # F-026: the field declaration ends at its line break.
        expect_statement_end

        PropertyNode.new(
          name: declare(raw_name),
          type: type_node,
          readonly: is_readonly,
          initializer: initializer,
          embed_always: embed_always,
          source_location: location
        )
      end

      # -- Type parsing ------------------------------------------------------

      def parse_type
        tok = advance
        raw_name = tok.value

        # FixedArray[T, N]
        if raw_name == "FixedArray" && check(TOK_LBRACKET)
          advance # '['
          elem_type = nested { parse_type }
          expect(TOK_COMMA)
          size_tok = expect(TOK_NUMBER)
          size = begin
            Integer(size_tok.value, 0)
          rescue ArgumentError
            0
          end
          expect(TOK_RBRACKET)
          return FixedArrayType.new(element: elem_type, length: size)
        end

        Frontend.py_parse_type_name(raw_name)
      end

      # -- Method definition -------------------------------------------------

      # N-093: the argument list of `@public(...)`. The only argument is the
      # keyword `sighash=<str>`; each one yields its string, and any other
      # argument (positional, another keyword, a non-str value) yields nil,
      # which is refused as a malformed spelling.
      def parse_public_decorator_args
        specs = []
        expect(TOK_LPAREN)
        while !check(TOK_RPAREN) && !check(TOK_NEWLINE) && !check(TOK_EOF)
          is_sighash_kw = check_ident("sighash") && @tokens[@pos + 1]&.kind == TOK_EQ
          if is_sighash_kw
            advance # 'sighash'
            advance # '='
          end
          # One argument value: up to the next top-level ',' or ')'.
          first = peek
          count = 0
          depth = 0
          while !check(TOK_NEWLINE) && !check(TOK_EOF)
            k = peek.kind
            break if (k == TOK_COMMA || k == TOK_RPAREN) && depth.zero?

            depth += 1 if k == TOK_LPAREN || k == TOK_LBRACKET
            depth -= 1 if k == TOK_RPAREN || k == TOK_RBRACKET
            advance
            count += 1
          end
          specs << (is_sighash_kw && count == 1 && first.kind == TOK_STRING ? first.value : nil)
          break unless match_tok(TOK_COMMA)
        end
        expect(TOK_RPAREN)
        specs
      end

      def parse_method_def(decorators, sighash_specs = [])
        location = loc
        expect_ident("def")

        name_tok = advance
        raw_name = name_tok.value

        # N-050: @staticmethod / @classmethod declare a class-level function,
        # not a contract method; `@public @staticmethod` used to be an entry point.
        if decorators.include?("staticmethod") || decorators.include?("classmethod")
          @errors << Diagnostic.new(message: Frontend.static_method_message(raw_name),
                                    severity: Severity::ERROR, loc: location)
        end

        # N-046: reset local tracking for this method's scope.
        @declared_locals = Set.new

        expect(TOK_LPAREN)
        params = parse_params
        expect(TOK_RPAREN)
        @method_params = Set.new(params.map(&:name))

        # Optional return type: -> Type
        declared_ret = nil
        if match_tok(TOK_ARROW)
          # N-331 refuses an unknown name. `None` is Python's spelling of
          # "returns nothing". D12 FE-F4: the declared type is kept on the
          # method for the type checker.
          ret_type = parse_type
          unless ret_type.is_a?(CustomType) && ret_type.name == "None"
            Frontend.reject_unknown_return_type(@errors, ret_type, raw_name, location, decorators.include?("public"))
            declared_ret = Frontend.declared_return_type(ret_type)
          end
        end

        expect(TOK_COLON)
        skip_newlines
        expect(TOK_INDENT)

        body = parse_statements

        match_tok(TOK_DEDENT)

        # Determine if this is the constructor
        if raw_name == "__init__"
          # N-093: the constructor is not a spending entry point.
          unless sighash_specs.empty?
            @errors << Diagnostic.new(message: SighashDirective.lost_directive_message("@sighash"),
                                      severity: Severity::ERROR, loc: location)
          end
          return MethodNode.new(
            name: "constructor",
            params: params,
            body: body,
            visibility: "public",
            source_location: location
          )
        end

        is_public = decorators.include?("public")
        method_name = declare(raw_name)
        # F-0284: the class loop finds the constructor by this name.
        if method_name == "constructor"
          @errors << Diagnostic.new(message: Frontend::METHOD_NAMED_CONSTRUCTOR,
                                    severity: Severity::ERROR, loc: location)
        end

        sighash = SighashDirective.resolve_native_sighash(method_name, is_public, sighash_specs)
        if sighash && sighash[:error]
          @errors << Diagnostic.new(message: sighash[:error], severity: Severity::ERROR, loc: location)
        end

        MethodNode.new(
          name: method_name,
          params: params,
          body: body,
          visibility: is_public ? "public" : "private",
          source_location: location,
          sighash_type: sighash && sighash[:value],
          return_type: declared_ret
        )
      end

      def expect_ident(value)
        tok = advance
        if tok.kind != TOK_IDENT || tok.value != value
          add_error("line #{tok.line}: expected '#{value}', got #{tok.value.inspect}")
        end
        tok
      end

      def parse_params
        params = []

        while !check(TOK_RPAREN) && !check(TOK_EOF)
          # Skip 'self' parameter
          if check_ident("self")
            advance
            match_tok(TOK_COMMA)
            next
          end

          name_tok = advance
          raw_name = name_tok.value

          type_node = nil
          if match_tok(TOK_COLON)
            type_node = parse_type
          end

          params << ParamNode.new(
            name: declare(raw_name),
            type: type_node || CustomType.new(name: "unknown")
          )

          break unless match_tok(TOK_COMMA)
        end

        params
      end

      def auto_generate_constructor(properties)
        uninit_props = properties.reject { |p| p.initializer }
        params = uninit_props.map { |p| ParamNode.new(name: p.name, type: p.type) }

        super_args = params.map { |p| Identifier.new(name: p.name) }

        default_loc = SourceLocation.new(file: @file_name, line: 1, column: 0)

        super_call = ExpressionStmt.new(
          expr: CallExpr.new(
            callee: Identifier.new(name: "super"),
            args: super_args
          ),
          source_location: default_loc
        )

        assignments = uninit_props.map do |p|
          AssignmentStmt.new(
            target: PropertyAccessExpr.new(property: p.name),
            value: Identifier.new(name: p.name),
            source_location: default_loc
          )
        end

        MethodNode.new(
          name: "constructor",
          params: params,
          body: [super_call] + assignments,
          visibility: "public",
          source_location: default_loc
        )
      end

      # -- Statement parsing -------------------------------------------------

      def parse_statements
        stmts = []

        @block_depth += 1
        while !check(TOK_DEDENT) && !check(TOK_EOF)
          skip_newlines
          break if check(TOK_DEDENT) || check(TOK_EOF)

          stmt = parse_statement
          stmts << stmt if stmt
          expect_statement_end
          skip_newlines
        end
        @block_depth -= 1

        stmts
      end

      # F-026: a simple statement ends at its line break; compound statements
      # end on a NEWLINE / DEDENT they consumed themselves. Pre-fix,
      # `lim = 0b1010` parsed as `lim = 0` plus a second statement `b1010`.
      def expect_statement_end
        return if check(TOK_NEWLINE) || check(TOK_DEDENT) || check(TOK_EOF)
        return if @pos.positive? && [TOK_NEWLINE, TOK_DEDENT].include?(@tokens[@pos - 1].kind)

        t = peek
        @errors << Frontend.lex_error(PY_STATEMENT_LINE_BREAK, @file_name, t.line, t.col)
        advance until check(TOK_NEWLINE) || check(TOK_DEDENT) || check(TOK_EOF)
      end

      def parse_statement
        nested { parse_statement_inner }
      end

      def parse_statement_inner
        location = loc

        # assert statement: assert expr
        if check_ident("assert")
          return parse_assert_statement(location)
        end

        # assert_ function call (handled as identifier in expression parsing)

        # if statement
        if check_ident("if")
          return parse_if_statement(location)
        end

        # for statement
        if check_ident("for")
          return parse_for_statement(location)
        end

        # return statement
        if check_ident("return")
          return parse_return_statement(location)
        end

        # pass statement
        if check_ident("pass")
          advance
          return nil
        end

        # super().__init__(...) — parse as constructor body
        if check_ident("super")
          return parse_super_call(location)
        end

        # self.prop = expr (assignment to property)
        if check_ident("self")
          return parse_self_statement(location)
        end

        # N-053: a statement must start with a name or a token that can begin
        # an expression; anything else (a stray `elif`, `from`, `@`, an
        # unexpected indent, ...) is refused with the shared diagnostic.
        tok = peek
        if (tok.kind == TOK_IDENT && PY_NON_EXPR_KEYWORDS.include?(tok.value)) ||
           (tok.kind != TOK_IDENT && !PY_EXPR_START_KINDS.include?(tok.kind))
          advance
          text = PY_TOKEN_NAMES.fetch(tok.kind, tok.value)
          @errors << Frontend.lex_error(Frontend.unsupported_statement_message(text), @file_name, tok.line, tok.col)
          return nil
        end

        # Variable declaration or expression statement
        if check(TOK_IDENT)
          return parse_ident_statement(location)
        end

        # N-053: a token that can begin an expression begins an expression
        # statement.
        ExpressionStmt.new(expr: parse_expression, source_location: location)
      end

      def parse_assert_statement(location)
        advance # 'assert'
        expr = parse_expression
        ExpressionStmt.new(
          expr: CallExpr.new(
            callee: Identifier.new(name: "assert"),
            args: [expr]
          ),
          source_location: location
        )
      end

      def parse_if_statement(location)
        expect_ident("if")
        condition = parse_expression
        expect(TOK_COLON)
        skip_newlines
        expect(TOK_INDENT)
        # N-046: a name first bound inside a branch stays branch-local.
        locals_before = @declared_locals.dup
        then_block = parse_statements
        @declared_locals = locals_before.dup
        match_tok(TOK_DEDENT)
        skip_newlines

        else_block = nil

        if check_ident("elif")
          elif_loc = loc
          else_block = [nested { parse_elif_statement(elif_loc) }]
          @declared_locals = locals_before.dup
        elsif check_ident("else")
          advance # 'else'
          expect(TOK_COLON)
          skip_newlines
          expect(TOK_INDENT)
          else_block = parse_statements
          @declared_locals = locals_before.dup
          match_tok(TOK_DEDENT)
        end

        IfStmt.new(
          condition: condition,
          then: then_block,
          else_: else_block || [],
          source_location: location
        )
      end

      def parse_elif_statement(location)
        expect_ident("elif")
        condition = parse_expression
        expect(TOK_COLON)
        skip_newlines
        expect(TOK_INDENT)
        # N-046: a name first bound inside a branch stays branch-local.
        locals_before = @declared_locals.dup
        then_block = parse_statements
        @declared_locals = locals_before.dup
        match_tok(TOK_DEDENT)
        skip_newlines

        else_block = nil

        if check_ident("elif")
          elif_loc = loc
          else_block = [nested { parse_elif_statement(elif_loc) }]
          @declared_locals = locals_before.dup
        elsif check_ident("else")
          advance
          expect(TOK_COLON)
          skip_newlines
          expect(TOK_INDENT)
          else_block = parse_statements
          @declared_locals = locals_before.dup
          match_tok(TOK_DEDENT)
        end

        IfStmt.new(
          condition: condition,
          then: then_block,
          else_: else_block || [],
          source_location: location
        )
      end

      # Emitted for a `range` step the unrolled loop model cannot represent.
      # Shared verbatim with the other six tiers.
      RANGE_STEP_DIAGNOSTIC =
        "range() step must be 1 or -1. The unrolled loop carries only a start value " \
        "and a unit step, so any other step -- range(0, 10, 2), say -- cannot be " \
        "represented and would be discarded."

      # The integer value of a literal expression, or nil when it is not one.
      #
      # A negative literal arrives as a unary minus over a positive one, so
      # both shapes have to be walked -- the same walk ANF lowering does, for
      # the same reason (N-138).
      def literal_int_value(expr)
        return expr.value if expr.is_a?(BigIntLiteral)

        if expr.is_a?(UnaryExpr) && expr.op == "-"
          inner = literal_int_value(expr.operand)
          return inner.nil? ? nil : -inner
        end
        nil
      end

      def parse_for_statement(location)
        expect_ident("for")

        iter_tok = advance
        if iter_tok.value == "self" # F-0466
          @errors << Diagnostic.new(message: "'self' is the contract and cannot be a loop variable",
                                    severity: Severity::ERROR,
                                    loc: SourceLocation.new(file: @file_name, line: iter_tok.line, column: iter_tok.col))
        end
        var_name = declare(iter_tok.value)
        # F-0428: Python keeps the loop variable bound after the loop; Rúnar
        # scopes it to the body. A loop variable that names an existing local
        # or parameter would leave reads after the loop on the old value.
        if @declared_locals.include?(var_name) || @method_params.include?(var_name)
          @errors << Diagnostic.new(message: Frontend.loop_variable_rebind_message(iter_tok.value),
                                    severity: Severity::ERROR,
                                    loc: SourceLocation.new(file: @file_name, line: iter_tok.line, column: iter_tok.col))
        else
          @loop_vars << [var_name, iter_tok.value, SourceLocation.new(file: @file_name, line: iter_tok.line, column: iter_tok.col)]
        end

        expect_ident("in")
        expect_ident("range")
        expect(TOK_LPAREN)

        # range(n), range(a, b), or range(a, b, step) with step in {1, -1}.
        #
        # The third argument is what lets the Python surface spell a COUNTDOWN.
        # Until it existed, `range` was the surface's only loop syntax and it
        # could only ascend, so `step = -1` -- a shape the ANF loop node has
        # carried since issue #121 and every tier lowers -- was unreachable
        # from Python, and no fixture could exercise it across all nine
        # surfaces.
        #
        # Only +-1 is accepted: the ANF loop node synthesizes iteration k as
        # `start + k*step` with a unit step, so `range(0, 10, 2)` has no
        # representation. Refusing it is the same rule the for-header surfaces
        # enforce on `i += 2` (N-061), stated in Python's spelling.
        first_arg = parse_expression
        descending = false
        if match_tok(TOK_COMMA)
          start_expr = first_arg
          end_expr = parse_expression
          if match_tok(TOK_COMMA)
            step = literal_int_value(parse_expression)
            if step == 1
              descending = false
            elsif step == -1
              descending = true
            else
              add_error(RANGE_STEP_DIAGNOSTIC)
            end
          end
        else
          start_expr = BigIntLiteral.new(value: 0)
          end_expr = first_arg
        end

        expect(TOK_RPAREN)
        expect(TOK_COLON)
        skip_newlines
        expect(TOK_INDENT)
        # N-046: the loop variable and the body's first bindings are body-local;
        # a rebinding of the loop variable inside the body is an assignment.
        locals_before_body = @declared_locals.dup
        @declared_locals.add(var_name)
        body = parse_statements
        @declared_locals = locals_before_body
        match_tok(TOK_DEDENT)

        init = VariableDeclStmt.new(
          name: var_name,
          type: PrimitiveType.new(name: "bigint"),
          mutable: true,
          init: start_expr,
          source_location: location
        )

        # `range` is half-open at BOTH ends: `range(5, 1, -1)` yields
        # 5, 4, 3, 2, so the descending guard is `i > stop`, exactly as `<` is
        # for ascending.
        condition = BinaryExpr.new(
          op: descending ? ">" : "<",
          left: Identifier.new(name: var_name),
          right: end_expr
        )

        update_expr =
          if descending
            DecrementExpr.new(operand: Identifier.new(name: var_name), prefix: false)
          else
            IncrementExpr.new(operand: Identifier.new(name: var_name), prefix: false)
          end
        update = ExpressionStmt.new(expr: update_expr, source_location: location)

        ForStmt.new(
          init: init,
          condition: condition,
          update: update,
          body: body,
          source_location: location
        )
      end

      def parse_return_statement(location)
        expect_ident("return")
        value = nil
        if !check(TOK_NEWLINE) && !check(TOK_DEDENT) && !check(TOK_EOF)
          value = parse_expression
        end
        ReturnStmt.new(value: value, source_location: location)
      end

      def parse_super_call(location)
        advance # 'super'
        expect(TOK_LPAREN)
        expect(TOK_RPAREN)
        expect(TOK_DOT)
        method_tok = advance # __init__
        unless method_tok.value == "__init__"
          add_error("Expected __init__ after super(), got '#{method_tok.value}'")
        end
        expect(TOK_LPAREN)
        args = []
        while !check(TOK_RPAREN) && !check(TOK_EOF)
          args << parse_expression
          break unless match_tok(TOK_COMMA)
        end
        expect(TOK_RPAREN)

        ExpressionStmt.new(
          expr: CallExpr.new(
            callee: Identifier.new(name: "super"),
            args: args
          ),
          source_location: location
        )
      end

      def parse_self_statement(location)
        expr = parse_expression

        # Assignment: self.x = expr
        if match_tok(TOK_EQ)
          value = parse_expression
          return AssignmentStmt.new(target: expr, value: value, source_location: location)
        end

        # Compound assignment
        compound_ops = {
          TOK_PLUSEQ     => "+",
          TOK_MINUSEQ    => "-",
          TOK_STAREQ     => "*",
          TOK_SLASHEQ    => "/",
          TOK_PERCENTEQ  => "%",
          TOK_SLASHSLASHEQ => "/",
        }
        compound_ops.each do |kind, bin_op|
          if match_tok(kind)
            right = parse_expression
            value = BinaryExpr.new(op: bin_op, left: expr, right: right)
            return AssignmentStmt.new(target: expr, value: value, source_location: location)
          end
        end

        # Expression statement (method call)
        ExpressionStmt.new(expr: expr, source_location: location)
      end

      def parse_ident_statement(location)
        name_tok = peek
        raw_name = name_tok.value

        # Variable declaration with type: name: Type = expr
        if peek_next.kind == TOK_COLON
          advance # ident
          advance # ':'
          type_node = parse_type
          init = if match_tok(TOK_EQ)
                   parse_expression
                 else
                   # F-0260: a bare annotation `fee: Bigint` binds nothing in
                   # Python and is refused (spec/grammar.md requires an
                   # initializer); the zero placeholder only keeps the AST
                   # well-formed after the error.
                   @errors << Diagnostic.new(message: Frontend.missing_initializer_message(raw_name),
                                             severity: Severity::ERROR, loc: location)
                   BigIntLiteral.new(value: 0)
                 end
          # N-046: rebinding a local of this method is an assignment in Python.
          return bind_local(declare(raw_name), raw_name, type_node, init, location)
        end

        # Simple name = expr (variable declaration without type)
        if peek_next.kind == TOK_EQ
          advance # ident
          advance # '='
          value = parse_expression
          # N-046: rebinding a local of this method is an assignment in Python.
          return bind_local(declare(raw_name), raw_name, nil, value, location)
        end

        # Parse as expression first
        expr = parse_expression

        # Simple assignment
        if match_tok(TOK_EQ)
          value = parse_expression
          return AssignmentStmt.new(target: expr, value: value, source_location: location)
        end

        # Compound assignment
        compound_ops = {
          TOK_PLUSEQ     => "+",
          TOK_MINUSEQ    => "-",
          TOK_STAREQ     => "*",
          TOK_SLASHEQ    => "/",
          TOK_PERCENTEQ  => "%",
          TOK_SLASHSLASHEQ => "/",
        }
        compound_ops.each do |kind, bin_op|
          if match_tok(kind)
            right = parse_expression
            value = BinaryExpr.new(op: bin_op, left: expr, right: right)
            return AssignmentStmt.new(target: expr, value: value, source_location: location)
          end
        end

        # Expression statement
        ExpressionStmt.new(expr: expr, source_location: location)
      end

      # -- Expression parsing ------------------------------------------------
      # Operator precedence (lowest to highest):
      #   conditional (x if cond else y) — Python ternary
      #   logical or (or)
      #   logical and (and)
      #   logical not (not)
      #   bitwise or (|)
      #   bitwise xor (^)
      #   bitwise and (&)
      #   equality (== !=)
      #   comparison (< <= > >=)
      #   shift (<< >>)
      #   additive (+ -)
      #   multiplicative (* / // %)
      #   unary (- ~ !)
      #   postfix (. [] ())
      #   primary

      def parse_expression
        nested { parse_ternary }
      end

      # Python conditional: expr if cond else alternate
      def parse_ternary
        expr = parse_or
        if check_ident("if")
          advance # 'if'
          condition = parse_or
          expect_ident("else")
          alternate = nested { parse_ternary }
          return TernaryExpr.new(condition: condition, consequent: expr, alternate: alternate)
        end
        expr
      end

      def parse_or
        start = loc
        left = parse_and
        while match_tok(TOK_PIPEPIPE) # 'or' mapped to TOK_PIPEPIPE
          right = parse_and
          left = BinaryExpr.new(op: "||", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_and
        start = loc
        left = parse_not
        while match_tok(TOK_AMPAMP) # 'and' mapped to TOK_AMPAMP
          right = parse_not
          left = BinaryExpr.new(op: "&&", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_not
        op_loc = loc
        if match_tok(TOK_BANG) # 'not' mapped to TOK_BANG
          operand = nested { parse_not }
          return UnaryExpr.new(op: "!", operand: operand, source_location: op_loc)
        end
        parse_bitwise_or
      end

      def parse_bitwise_or
        start = loc
        left = parse_bitwise_xor
        while match_tok(TOK_PIPE)
          right = parse_bitwise_xor
          left = BinaryExpr.new(op: "|", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_bitwise_xor
        start = loc
        left = parse_bitwise_and
        while match_tok(TOK_CARET)
          right = parse_bitwise_and
          left = BinaryExpr.new(op: "^", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_bitwise_and
        start = loc
        left = parse_equality
        while match_tok(TOK_AMP)
          right = parse_equality
          left = BinaryExpr.new(op: "&", left: left, right: right, source_location: start)
        end
        left
      end

      # F-0916: Python reads `a == b == c` as `a == b and b == c`, with all
      # comparison operators on one level; this parser folds left over two
      # levels. A second comparison operator in one unparenthesised comparison
      # is refused. note_relational and note_equality run before every token
      # of their loops.
      def note_relational(first)
        tok = peek
        unless [TOK_LT, TOK_LTEQ, TOK_GT, TOK_GTEQ].include?(tok.kind)
          @last_relational = first
          return first
        end
        refuse_chain(tok) if first
        first || tok
      end

      def note_equality(count)
        rel = @last_relational
        @last_relational = nil
        tok = peek
        is_eq = [TOK_EQEQ, TOK_BANGEQ].include?(tok.kind)
        if is_eq && (count.positive? || rel)
          refuse_chain(tok)
        elsif count.positive? && rel
          refuse_chain(rel)
        end
        is_eq ? count + 1 : count
      end

      def refuse_chain(tok)
        @errors << Frontend.lex_error(Frontend::PY_CHAINED_COMPARISON, @file_name, tok.line, tok.col)
      end

      def parse_equality
        start = loc
        left = parse_comparison
        count = 0
        loop do
          count = note_equality(count)
          if match_tok(TOK_EQEQ)
            right = parse_comparison
            left = BinaryExpr.new(op: "===", left: left, right: right, source_location: start)
          elsif match_tok(TOK_BANGEQ)
            right = parse_comparison
            left = BinaryExpr.new(op: "!==", left: left, right: right, source_location: start)
          else
            break
          end
        end
        left
      end

      def parse_comparison
        start = loc
        left = parse_shift
        first = nil
        loop do
          first = note_relational(first)
          if match_tok(TOK_LT)
            right = parse_shift
            left = BinaryExpr.new(op: "<", left: left, right: right, source_location: start)
          elsif match_tok(TOK_LTEQ)
            right = parse_shift
            left = BinaryExpr.new(op: "<=", left: left, right: right, source_location: start)
          elsif match_tok(TOK_GT)
            right = parse_shift
            left = BinaryExpr.new(op: ">", left: left, right: right, source_location: start)
          elsif match_tok(TOK_GTEQ)
            right = parse_shift
            left = BinaryExpr.new(op: ">=", left: left, right: right, source_location: start)
          else
            break
          end
        end
        left
      end

      def parse_shift
        start = loc
        left = parse_additive
        loop do
          if match_tok(TOK_LSHIFT)
            right = parse_additive
            left = BinaryExpr.new(op: "<<", left: left, right: right, source_location: start)
          elsif match_tok(TOK_RSHIFT)
            right = parse_additive
            left = BinaryExpr.new(op: ">>", left: left, right: right, source_location: start)
          else
            break
          end
        end
        left
      end

      def parse_additive
        start = loc
        left = parse_multiplicative
        loop do
          if match_tok(TOK_PLUS)
            right = parse_multiplicative
            left = BinaryExpr.new(op: "+", left: left, right: right, source_location: start)
          elsif match_tok(TOK_MINUS)
            right = parse_multiplicative
            left = BinaryExpr.new(op: "-", left: left, right: right, source_location: start)
          else
            break
          end
        end
        left
      end

      def parse_multiplicative
        start = loc
        left = parse_unary
        loop do
          if match_tok(TOK_STAR)
            right = parse_unary
            left = BinaryExpr.new(op: "*", left: left, right: right, source_location: start)
          elsif match_tok(TOK_SLASHSLASH) # Python // -> / in AST
            right = parse_unary
            left = BinaryExpr.new(op: "/", left: left, right: right, source_location: start)
          elsif match_tok(TOK_SLASH)
            right = parse_unary
            left = BinaryExpr.new(op: "/", left: left, right: right, source_location: start)
          elsif match_tok(TOK_PERCENT)
            right = parse_unary
            left = BinaryExpr.new(op: "%", left: left, right: right, source_location: start)
          else
            break
          end
        end
        left
      end

      def parse_unary
        op_loc = loc
        if match_tok(TOK_MINUS)
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "-", operand: operand, source_location: op_loc)
        end
        if match_tok(TOK_TILDE)
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "~", operand: operand, source_location: op_loc)
        end
        if match_tok(TOK_BANG)
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "!", operand: operand, source_location: op_loc)
        end
        parse_power
      end

      # `**` is the documented spelling of the builtin `pow(base, exp)`
      # (docs/formats/python.md): right-associative, tighter than a unary minus
      # on its left, with a unary operand allowed on its right.
      def parse_power
        base = parse_postfix
        if match_tok(TOK_STARSTAR)
          exp = nested { parse_unary }
          return CallExpr.new(callee: Identifier.new(name: "pow"), args: [base, exp])
        end
        base
      end

      def parse_postfix
        expr = parse_primary
        loop do
          # Member access: expr.name or expr.name(...)
          if match_tok(TOK_DOT)
            prop_tok = advance
            prop_name = Frontend.py_convert_name(prop_tok.value)

            if check(TOK_LPAREN)
              args = parse_call_args
              if expr.is_a?(Identifier) && expr.name == "self"
                expr = CallExpr.new(
                  callee: MemberExpr.new(
                    object: Identifier.new(name: "this"),
                    property: prop_name
                  ),
                  args: args
                )
              else
                expr = CallExpr.new(
                  callee: MemberExpr.new(object: expr, property: prop_name),
                  args: args
                )
              end
            else
              if expr.is_a?(Identifier) && expr.name == "self"
                expr = PropertyAccessExpr.new(property: prop_name)
              else
                expr = MemberExpr.new(object: expr, property: prop_name)
              end
            end

          # Function call: expr(...)
          elsif check(TOK_LPAREN) && callable?(expr)
            args = parse_call_args
            expr = CallExpr.new(callee: expr, args: args)

          # Index access: expr[index]
          elsif match_tok(TOK_LBRACKET)
            index = parse_expression
            expect(TOK_RBRACKET)
            expr = IndexAccessExpr.new(object: expr, index: index)

          else
            break
          end
        end
        expr
      end

      def callable?(expr)
        expr.is_a?(Identifier) || expr.is_a?(MemberExpr)
      end

      def parse_call_args
        expect(TOK_LPAREN)
        args = []
        while !check(TOK_RPAREN) && !check(TOK_EOF)
          args << parse_expression
          break unless match_tok(TOK_COMMA)
        end
        expect(TOK_RPAREN)
        args
      end

      def parse_primary
        tok = peek

        # Number literal
        if tok.kind == TOK_NUMBER
          advance
          return parse_number(tok.value)
        end

        # Boolean literals
        if tok.kind == TOK_IDENT && (tok.value == "true" || tok.value == "false")
          @errors << Diagnostic.new(message: Frontend::PY_LOWERCASE_BOOL, severity: Severity::ERROR,
                                    loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
        end
        if tok.kind == TOK_IDENT && tok.value == "True"
          advance
          return BoolLiteral.new(value: true)
        end
        if tok.kind == TOK_IDENT && tok.value == "False"
          advance
          return BoolLiteral.new(value: false)
        end

        # X-0014: None as a value is refused (it used to read as 0); the zero
        # placeholder only keeps the AST well-formed after the error.
        if tok.kind == TOK_IDENT && tok.value == "None"
          @errors << Diagnostic.new(message: Frontend::PY_NONE_VALUE, severity: Severity::ERROR,
                                    loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
          advance
          return BigIntLiteral.new(value: 0)
        end

        # Hex string literal
        if tok.kind == TOK_HEXSTRING
          advance
          return ByteStringLiteral.new(value: tok.value, source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
        end

        # String literal
        if tok.kind == TOK_STRING
          advance
          return ByteStringLiteral.new(value: tok.value, source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
        end

        # Array literal: [expr, ...]
        if tok.kind == TOK_LBRACKET
          advance
          elements = []
          while !check(TOK_RBRACKET) && !check(TOK_EOF)
            elements << parse_expression
            break unless match_tok(TOK_COMMA)
          end
          expect(TOK_RBRACKET)
          return ArrayLiteralExpr.new(elements: elements)
        end

        # bytes.fromhex("...")
        if tok.kind == TOK_IDENT && tok.value == "bytes"
          if peek_next.kind == TOK_DOT
            saved_pos = @pos
            advance # 'bytes'
            advance # '.'
            if check_ident("fromhex")
              advance # 'fromhex'
              expect(TOK_LPAREN)
              str_tok = peek
              str_loc = SourceLocation.new(file: @file_name, line: str_tok.line, column: str_tok.col)
              # F-0432: only a str literal. An identifier's name, a number or
              # a bytes literal used to be taken as hex text.
              if str_tok.kind != TOK_STRING
                @errors << Diagnostic.new(message: Frontend::PY_FROMHEX_STRING_LITERAL,
                                          severity: Severity::ERROR, loc: str_loc)
                advance unless str_tok.kind == TOK_RPAREN
                expect(TOK_RPAREN)
                return ByteStringLiteral.new(value: "", source_location: str_loc)
              end
              advance
              expect(TOK_RPAREN)
              return ByteStringLiteral.new(value: str_tok.value, source_location: str_loc)
            else
              @pos = saved_pos
            end
          end
        end

        # F-0254: kept as +self+. The postfix loop folds +self.x+ into the
        # contract property, so a source-level +this+ (an ordinary name in
        # Python) must not share its spelling.
        if tok.kind == TOK_IDENT && tok.value == "self"
          advance
          return Identifier.new(name: "self")
        end

        # Parenthesized expression
        if tok.kind == TOK_LPAREN
          advance
          expr = parse_expression
          expect(TOK_RPAREN)
          return expr
        end

        # Identifier or function call
        if tok.kind == TOK_IDENT
          advance
          raw_name = tok.value
          name = Frontend.py_convert_name(raw_name)
          return Identifier.new(name: name, source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
        end

        add_error("line #{tok.line}: unexpected token #{tok.value.inspect}")
        advance
        BigIntLiteral.new(value: 0)
      end

      def parse_number(s)
        val = begin
          Integer(s, 0)
        rescue ArgumentError
          0
        end
        # No int64 clamp: BigIntLiteral carries arbitrary-precision Integer
        # values end-to-end. _make_load_const_int promotes oversize values to
        # a `"...n"` decimal-string for cross-tier JSON round-trip parity.
        BigIntLiteral.new(value: val)
      end
    end

    # -----------------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------------

    # Parse a Python-syntax Runar contract (.runar.py).
    #
    # @param source [String] the source code
    # @param file_name [String] the file name (used in diagnostics)
    # @return [ParseResult]
    def self.parse_python(source, file_name)
      # F-011: run the parser below and keep its tokenizer's diagnostics.
      # DoS-bound size guard, enforced at every exported parser entry, not
      # just _parse_source. N-136.
      RunarCompiler::Frontend::InputLimits.assert_source_bytes_under_limit(source)
      # X-0008: the dispatcher's separator refusal, here too (a lone CR stays
      # allowed on this surface).
      sep = RunarCompiler::Frontend::InputLimits.separator_guard_result(source)
      return sep unless sep.nil?

      lex = []
      Frontend.with_lex_errors(
        InputLimits.with_nesting_limit(file_name) { _parse_python_tokens(source, file_name, lex) }, lex
      )
    end

    def self._parse_python_tokens(source, file_name, lex)
      p = PythonParser.new(file_name)
      p.tokens = tokenize_python(source, lex, file_name)
      p.pos = 0

      begin
        contract = p.parse_contract
      rescue InputLimits::SourceNestingError
        raise
      rescue => e
        return ParseResult.new(
          errors: [Diagnostic.new(message: e.message, severity: Severity::ERROR)]
        )
      end

      p.errors.concat(IdentifierCollision.diagnostics(p.declared || []))
      if p.errors.any?
        return ParseResult.new(contract: contract, errors: p.errors)
      end

      ParseResult.new(contract: contract)
    end
  end
end
