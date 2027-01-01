# frozen_string_literal: true

# Go contract format parser (.runar.go) for the Runar compiler.
#
# Ported from packages/runar-compiler/src/passes/01-parse-go.ts.
# Hand-written tokenizer + recursive descent parser for Go contract syntax.

require "set"
require_relative "ast_nodes"
require_relative "diagnostic"
require_relative "parse_result"
require_relative "identifier_collision"
require_relative "input_limits"
require_relative "sighash_directive"
require_relative "constructor_writes"

module RunarCompiler
  module Frontend
    # -------------------------------------------------------------------
    # Go token type constants (namespaced to avoid collisions)
    # -------------------------------------------------------------------

    module GoTokens
      TOK_EOF          = 0
      TOK_IDENT        = 1
      TOK_NUMBER       = 2
      TOK_HEXSTRING    = 3
      TOK_STRING       = 4
      TOK_LBRACE       = 5
      TOK_RBRACE       = 6
      TOK_LPAREN       = 7
      TOK_RPAREN       = 8
      TOK_LBRACKET     = 9
      TOK_RBRACKET     = 10
      TOK_SEMICOLON    = 11
      TOK_COMMA        = 12
      TOK_DOT          = 13
      TOK_COLON        = 14
      TOK_ASSIGN       = 15
      TOK_EQEQ         = 16
      TOK_NOTEQ        = 17
      TOK_LT           = 18
      TOK_LTEQ         = 19
      TOK_GT           = 20
      TOK_GTEQ         = 21
      TOK_PLUS         = 22
      TOK_MINUS        = 23
      TOK_STAR         = 24
      TOK_SLASH        = 25
      TOK_PERCENT      = 26
      TOK_BANG         = 27
      TOK_TILDE        = 28
      TOK_AMP          = 29
      TOK_PIPE         = 30
      TOK_CARET        = 31
      TOK_AMPAMP       = 32
      TOK_PIPEPIPE     = 33
      TOK_PLUSEQ       = 34
      TOK_MINUSEQ      = 35
      TOK_STAREQ       = 36
      TOK_SLASHEQ      = 37
      TOK_PERCENTEQ    = 38
      TOK_PLUSPLUS      = 39
      TOK_MINUSMINUS   = 40
      TOK_COLONEQ      = 41  # :=
      TOK_LSHIFT       = 42  # <<
      TOK_RSHIFT       = 43  # >>
      TOK_BACKTICK     = 44
    end

    # A single token produced by the Go tokenizer.
    GoToken = Struct.new(:kind, :value, :line, :col, keyword_init: true)

    # -------------------------------------------------------------------
    # Go type mapping
    # -------------------------------------------------------------------

    GO_TYPE_MAP = {
      "Int"             => "bigint",
      "Bigint"          => "bigint",
      "BigintBig"       => "bigint",
      "Bool"            => "boolean",
      "bool"            => "boolean",
      "int64"           => "bigint",
      "ByteString"      => "ByteString",
      "PubKey"          => "PubKey",
      "Sig"             => "Sig",
      "Sha256"          => "Sha256",
      "Sha256Digest"    => "Sha256",
      "Ripemd160"       => "Ripemd160",
      "Ripemd160Hash"   => "Ripemd160",
      "Addr"            => "Addr",
      "SigHashPreimage" => "SigHashPreimage",
      "RabinSig"        => "RabinSig",
      "RabinPubKey"     => "RabinPubKey",
      "Point"           => "Point",
    }.freeze

    # -------------------------------------------------------------------
    # PascalCase to camelCase conversion
    # -------------------------------------------------------------------

    def self.go_to_camel(name)
      return name if name.empty?

      first = name[0]
      # Only convert if it starts with an uppercase letter
      if first == first.upcase && first != first.downcase
        return first.downcase + name[1..]
      end
      name
    end

    # -------------------------------------------------------------------
    # Go builtin name mapping (PascalCase -> camelCase)
    # -------------------------------------------------------------------

    GO_BUILTIN_MAP = {
      # the *Big peers of num2bin / bin2num. They lower to the SAME builtins as Num2Bin / Bin2Num, exactly as compilers/go has always done: the suffix names a different Go RUNTIME type (*big.Int, so the Go-side mock does not truncate), not a different Script operation. Six tiers fell through to the default rule and produced `num2BinBig` / `bin2NumBig`, names no builtin registry has (R-Bigint)
      "Num2BinBig" => "num2bin",
      "Bin2NumBig" => "bin2num",

      # the *Big peers of abs / gcd. Same rule as Num2BinBig / Bin2NumBig above: the
      # suffix names a different Go RUNTIME type (*big.Int, so the Go-side mock does
      # not narrow at MinInt64), not a different Script operation -- OP_ABS and the gcd
      # builtin are arbitrary-width after Genesis. These were mapped in ZERO tiers
      # while `Abs(math.MinInt64)` and `Gcd(math.MinInt64, 0)` in packages/runar-go
      # panic telling the author to use them, naming the .runar.go parser as the thing
      # that lowers them.
      "AbsBig" => "abs",
      "GcdBig" => "gcd",
      # Assertions
      "Assert" => "assert",
      # Hashing
      "Hash160" => "hash160", "Hash256" => "hash256", "Sha256" => "sha256", "Sha256Hash" => "sha256", "Ripemd160" => "ripemd160",
      # Signature verification
      "CheckSig" => "checkSig", "CheckMultiSig" => "checkMultiSig",
      "CheckPreimage" => "checkPreimage", "VerifyRabinSig" => "verifyRabinSig",
      # Post-quantum
      "VerifyWOTS" => "verifyWOTS",
      "VerifyWOTSPlus" => "verifyWOTSPlus",
      "VerifySLHDSA_SHA2_128s" => "verifySLHDSA_SHA2_128s",
      "VerifySLHDSA_SHA2_128f" => "verifySLHDSA_SHA2_128f",
      "VerifySLHDSA_SHA2_192s" => "verifySLHDSA_SHA2_192s",
      "VerifySLHDSA_SHA2_192f" => "verifySLHDSA_SHA2_192f",
      "VerifySLHDSA_SHA2_256s" => "verifySLHDSA_SHA2_256s",
      "VerifySLHDSA_SHA2_256f" => "verifySLHDSA_SHA2_256f",
      # NIST EC curves
      "VerifyECDSAP256" => "verifyECDSA_P256",
      "VerifyECDSAP384" => "verifyECDSA_P384",
      # Byte operations
      "Num2Bin" => "num2bin", "Bin2Num" => "bin2num", "Int2Str" => "int2str",
      "Cat" => "cat", "Substr" => "substr", "Split" => "split",
      "Left" => "left", "Right" => "right",
      "Len" => "len", "Pack" => "pack", "Unpack" => "unpack",
      "ReverseBytes" => "reverseBytes", "ToByteString" => "toByteString",
      "ToBool" => "bool",
      # Preimage extractors
      "ExtractVersion" => "extractVersion",
      "ExtractHashPrevouts" => "extractHashPrevouts",
      "ExtractHashSequence" => "extractHashSequence",
      "ExtractOutpoint" => "extractOutpoint",
      "ExtractScriptCode" => "extractScriptCode",
      "ExtractSequence" => "extractSequence",
      "ExtractSigHashType" => "extractSigHashType",
      "ExtractInputIndex" => "extractInputIndex",
      "ExtractOutputs" => "extractOutputs",
      "ExtractOutputHash" => "extractOutputHash",
      "ExtractAmount" => "extractAmount",
      "ExtractLocktime" => "extractLocktime",
      # Intent sub-covenant intrinsics (BSVM Phase 13)
      "ExtractPrevOutputScript" => "extractPrevOutputScript",
      "RequireOutputP2PKH" => "requireOutputP2PKH",
      "CurrentBlockHeight" => "currentBlockHeight",
      "ContinuationAmount" => "continuationAmount",
      # Output construction
      "AddOutput" => "addOutput", "AddRawOutput" => "addRawOutput",
      "AddDataOutput" => "addDataOutput",
      "GetStateScript" => "getStateScript",
      # Math builtins
      "Abs" => "abs", "Min" => "min", "Max" => "max", "Within" => "within",
      "Safediv" => "safediv", "Safemod" => "safemod", "Clamp" => "clamp", "Sign" => "sign",
      "Pow" => "pow", "MulDiv" => "mulDiv", "PercentOf" => "percentOf", "Sqrt" => "sqrt",
      "Gcd" => "gcd", "Divmod" => "divmod", "Log2" => "log2",
      # EC builtins
      "EcAdd" => "ecAdd", "EcMul" => "ecMul", "EcMulGen" => "ecMulGen",
      "EcNegate" => "ecNegate", "EcOnCurve" => "ecOnCurve", "EcModReduce" => "ecModReduce",
      "EcEncodeCompressed" => "ecEncodeCompressed", "EcMakePoint" => "ecMakePoint",
      "EcPointX" => "ecPointX", "EcPointY" => "ecPointY",
      # SHA-256 partial
      "Sha256Compress" => "sha256Compress", "Sha256Finalize" => "sha256Finalize",
    }.freeze

    # Known type names used for type cast detection.
    #
    # MUST stay disjoint from GO_BUILTIN_MAP. `Sha256` and `Ripemd160` are both
    # Rúnar type names and Rúnar builtin names, and the Go surface spells a cast
    # and a call identically -- `runar.Sha256(x)`. While both names sat here the
    # cast branch ran first and `runar.Sha256(preimage)` unwrapped to its own
    # argument: `assert(sha256(x) == digest)` compiled to `assert(x == digest)`,
    # with the digest in the locking script for anyone to read and push back.
    #
    # In call position the FUNCTION wins. docs/formats/go.md has documented
    # `runar.Sha256(data)` -> `sha256(data)` since the surface shipped, five of
    # the seven tiers already implemented it, and the cast reading loses nothing:
    # both names are ByteString subtypes, so the conversion was an identity on
    # the value and a no-op on the bytes. They still resolve as TYPES -- that is
    # GO_TYPE_MAP, consulted from type position only.
    #
    # test/test_parser_go.rb asserts the disjointness; adding a name to both
    # tables is what reintroduces the bug.
    GO_CAST_TYPES = %w[
      Int Bigint BigintBig Bool ByteString PubKey Sig
      Addr SigHashPreimage RabinSig RabinPubKey Point
    ].to_set.freeze

    # The Rúnar binary operator each `BigintBig` helper stands for.
    #
    # runar.BigintBig is *big.Int in packages/runar-go and Go has no operator
    # overloading, so a .runar.go contract carrying arbitrary-precision values
    # spells `a === b` as `runar.BigintBigEqual(a, b)` -- and it has to emit the
    # script the operator emits. Mirrors bigintBigOpFor in
    # compilers/go/frontend/parser_gocontract.go and its peers in the TS, Rust,
    # Python, Zig and Java tiers, plus the eleven helpers in
    # packages/runar-go/runar.go. The rewrite lived only in compilers/go until
    # R-Bigint, although all seven tiers parse .runar.go -- a frontend-parity
    # break no fixture exercised.
    GO_BIGINTBIG_OPS = {
      "BigintBigLess"       => "<",
      "BigintBigLessEq"     => "<=",
      "BigintBigGreater"    => ">",
      "BigintBigGreaterEq"  => ">=",
      "BigintBigEqual"      => "===",
      "BigintBigNotEqual"   => "!==",
      "BigintBigAdd"        => "+",
      "BigintBigSub"        => "-",
      "BigintBigMul"        => "*",
      "BigintBigMod"        => "%",
      "BigintBigDiv"        => "/"
    }.freeze

    def self.go_map_builtin(name)
      return GO_BUILTIN_MAP[name] if GO_BUILTIN_MAP.key?(name)

      # Default: lowercase first letter
      return name if name.empty?

      name[0].downcase + name[1..]
    end

    # N-437: decode the body of a Go interpreted string literal with Go's
    # rules (https://go.dev/ref/spec#String_literals). Returns [bytes, bad]:
    # `bytes` is the Go string's bytes (literal text and \u / \U escapes UTF-8
    # encoded, \xNN and octal \NNN (at most 255) the single byte); `bad` is the
    # offending escape (the backslash plus the escape letter, or the whole
    # octal run) for an escape Go refuses, else nil.
    GO_SIMPLE_ESCAPES = {
      "a" => "\a", "b" => "\b", "f" => "\f", "n" => "\n",
      "r" => "\r", "t" => "\t", "v" => "\v", "\\" => "\\", '"' => '"'
    }.freeze

    def self.go_decode_string(raw)
      out = String.new(encoding: Encoding::ASCII_8BIT)
      i = 0
      n = raw.length
      while i < n
        c = raw[i]
        unless c == "\\"
          out << c.b
          i += 1
          next
        end
        nx = i + 1 < n ? raw[i + 1] : ""
        if GO_SIMPLE_ESCAPES.key?(nx)
          out << GO_SIMPLE_ESCAPES[nx].b
          i += 2
        elsif nx == "x"
          h = raw[(i + 2), 2].to_s
          return [out, "\\x"] unless h.match?(/\A[0-9a-fA-F]{2}\z/)

          out << h.to_i(16).chr
          i += 4
        elsif nx == "u" || nx == "U"
          width = nx == "u" ? 4 : 8
          h = raw[(i + 2), width].to_s
          return [out, "\\#{nx}"] unless h.match?(/\A[0-9a-fA-F]+\z/) && h.length == width

          cp = h.to_i(16)
          return [out, "\\#{nx}"] if cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)

          out << [cp].pack("U").b
          i += 2 + width
        elsif nx.match?(/\A[0-7]\z/)
          run = raw[(i + 1), 3].to_s[/\A[0-7]{1,3}/]
          return [out, "\\#{run}"] if run.length < 3 || run.to_i(8) > 0xff

          out << run.to_i(8).chr
          i += 4
        else
          return [out, "\\#{nx}"]
        end
      end
      [out, nil]
    end

    # The bytes of a Go interpreted string literal (see go_decode_string).
    def self.go_decode_string_escapes(raw)
      go_decode_string(raw).first
    end

    def self.go_map_type(name)
      mapped = GO_TYPE_MAP[name] || name
      if primitive_type?(mapped)
        return PrimitiveType.new(name: mapped)
      end
      CustomType.new(name: mapped)
    end

    # -------------------------------------------------------------------
    # Tokenizer
    # -------------------------------------------------------------------

    TWO_CHAR_OPS_GO = {
      ":=" => GoTokens::TOK_COLONEQ,
      "==" => GoTokens::TOK_EQEQ,
      "!=" => GoTokens::TOK_NOTEQ,
      "<=" => GoTokens::TOK_LTEQ,
      ">=" => GoTokens::TOK_GTEQ,
      "<<" => GoTokens::TOK_LSHIFT,
      ">>" => GoTokens::TOK_RSHIFT,
      "&&" => GoTokens::TOK_AMPAMP,
      "||" => GoTokens::TOK_PIPEPIPE,
      "++" => GoTokens::TOK_PLUSPLUS,
      "--" => GoTokens::TOK_MINUSMINUS,
      "+=" => GoTokens::TOK_PLUSEQ,
      "-=" => GoTokens::TOK_MINUSEQ,
      "*=" => GoTokens::TOK_STAREQ,
      "/=" => GoTokens::TOK_SLASHEQ,
      "%=" => GoTokens::TOK_PERCENTEQ,
    }.freeze

    ONE_CHAR_OPS_GO = {
      "(" => GoTokens::TOK_LPAREN,
      ")" => GoTokens::TOK_RPAREN,
      "[" => GoTokens::TOK_LBRACKET,
      "]" => GoTokens::TOK_RBRACKET,
      "{" => GoTokens::TOK_LBRACE,
      "}" => GoTokens::TOK_RBRACE,
      "," => GoTokens::TOK_COMMA,
      "." => GoTokens::TOK_DOT,
      ":" => GoTokens::TOK_COLON,
      ";" => GoTokens::TOK_SEMICOLON,
      "=" => GoTokens::TOK_ASSIGN,
      "<" => GoTokens::TOK_LT,
      ">" => GoTokens::TOK_GT,
      "+" => GoTokens::TOK_PLUS,
      "-" => GoTokens::TOK_MINUS,
      "*" => GoTokens::TOK_STAR,
      "/" => GoTokens::TOK_SLASH,
      "%" => GoTokens::TOK_PERCENT,
      "!" => GoTokens::TOK_BANG,
      "~" => GoTokens::TOK_TILDE,
      "&" => GoTokens::TOK_AMP,
      "|" => GoTokens::TOK_PIPE,
      "^" => GoTokens::TOK_CARET,
    }.freeze

    GO_HEX_CHARS = "0123456789abcdefABCDEF"

    def self.go_ident_start?(ch)
      (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch == "_"
    end

    def self.go_ident_part?(ch)
      go_ident_start?(ch) || (ch >= "0" && ch <= "9")
    end

    # +directives+ (N-093) collects every Go DSL directive comment
    # `//runar:<name> <args>` (Go's own `//go:` convention: no space after
    # `//`) as {name:, args:, token_index:, line:, column:}. +token_index+ is
    # the index of the first token after the comment, so a directive attaches
    # to the declaration that follows it, with only comments and blank lines
    # in between.
    def self.tokenize_go(source, lex = [], file_name = "", directives = [])
      tokens = []
      line = 1
      col = 0
      i = 0
      n = source.length

      while i < n
        ch = source[i]

        # Newlines
        if ch == "\n"
          i += 1
          line += 1
          col = 0
          next
        end
        if ch == "\r"
          i += 1
          if i < n && source[i] == "\n"
            i += 1
          end
          line += 1
          col = 0
          next
        end

        # Whitespace
        if ch == " " || ch == "\t"
          i += 1
          col += 1
          next
        end

        # Single-line comment //
        if ch == "/" && i + 1 < n && source[i + 1] == "/"
          comment_start = i
          while i < n && source[i] != "\n" && source[i] != "\r"
            i += 1
          end
          # N-093: `//runar:<name> <args>` is a directive, not prose.
          text = source[comment_start...i]
          if text.start_with?("//runar:")
            body = text["//runar:".length..]
            dname = body[/\A[^ \t]*/]
            directives << { name: dname, args: body[dname.length..], token_index: tokens.length,
                             line: line, column: col }
          end
          next
        end

        # Multi-line comment /* ... */
        if ch == "/" && i + 1 < n && source[i + 1] == "*"
          open_line = line
          open_col = col
          i += 2
          col += 2
          closed = false
          while i < n
            if source[i] == "*" && i + 1 < n && source[i + 1] == "/"
              i += 2
              col += 2
              closed = true
              break
            end
            if source[i] == "\n"
              line += 1
              col = 0
            else
              col += 1
            end
            i += 1
          end
          # F-0741: an unclosed comment is reported at its opening `/*`, as
          # Go does. Go block comments do not nest.
          lex << Frontend.lex_error(UNTERMINATED_BLOCK_COMMENT, file_name, open_line, open_col) unless closed
          next
        end

        start_col = col

        # Backtick-delimited struct tags
        if ch == "`"
          tag_line = line
          i += 1
          col += 1
          tag_start = i
          while i < n && source[i] != "`"
            if source[i] == "\n"
              line += 1
              col = 0
            else
              col += 1
            end
            i += 1
          end
          val = source[tag_start...i]
          # F-011: a raw string may span lines, so only end of file leaves it
          # unterminated.
          if i < n
            i += 1
            col += 1
          else
            lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, tag_line, start_col)
          end
          tokens << GoToken.new(kind: GoTokens::TOK_BACKTICK, value: val, line: line, col: start_col)
          next
        end

        # String literal
        if ch == '"'
          i += 1
          col += 1
          str_start = i
          # F-011: a literal that reaches a line break (escaped or not) or end
          # of file is unterminated; it must never run on into the next lines.
          while i < n && source[i] != '"' && source[i] != "\n" && source[i] != "\r"
            if source[i] == "\\"
              break if i + 1 >= n || source[i + 1] == "\n" || source[i + 1] == "\r"

              i += 1
              col += 1
            end
            if i < n
              i += 1
              col += 1
            end
          end
          val = source[str_start...i]
          if i < n && source[i] == '"'
            i += 1
            col += 1
          else
            lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, line, start_col)
          end
          # N-437: an escape Go refuses is refused here too.
          _, bad_escape = Frontend.go_decode_string(val)
          lex << Frontend.lex_error(Frontend.invalid_escape_sequence_message(bad_escape), file_name, line, start_col) if bad_escape
          tokens << GoToken.new(kind: GoTokens::TOK_STRING, value: val, line: line, col: start_col)
          next
        end

        # Number (F-026): the whole glued [0-9A-Za-z_] run is one literal.
        if ch >= "0" && ch <= "9"
          stop, value, = IntLiteral.lex_number("go", source, i, lex, file_name, line, start_col)
          col += stop - i
          i = stop
          tokens << GoToken.new(kind: GoTokens::TOK_NUMBER, value: value, line: line, col: start_col)
          next
        end

        # Identifiers and keywords
        if go_ident_start?(ch)
          id_start = i
          while i < n && go_ident_part?(source[i])
            i += 1
            col += 1
          end
          word = source[id_start...i]
          tokens << GoToken.new(kind: GoTokens::TOK_IDENT, value: word, line: line, col: start_col)
          next
        end

        # Two-character operators
        if i + 1 < n
          two = source[i, 2]
          two_kind = TWO_CHAR_OPS_GO[two]
          unless two_kind.nil?
            tokens << GoToken.new(kind: two_kind, value: two, line: line, col: start_col)
            i += 2
            col += 2
            next
          end
        end

        # Single-character operators
        one_kind = ONE_CHAR_OPS_GO[ch]
        unless one_kind.nil?
          tokens << GoToken.new(kind: one_kind, value: ch, line: line, col: start_col)
          i += 1
          col += 1
          next
        end

        # N-214: an unrecognised character is refused, as the TS reference
        # does, rather than skipped: skipping compiled `a + § b` as `a + b`.
        lex << Frontend.lex_error("Unexpected character '#{ch}'", file_name, line, start_col)
        i += 1
        col += 1
      end

      tokens << GoToken.new(kind: GoTokens::TOK_EOF, value: "", line: line, col: col)
      tokens
    end

    # -------------------------------------------------------------------
    # Go parser
    # -------------------------------------------------------------------

    # F-010 diagnostics -- emitted verbatim by every tier's .runar.go parser
    # (TS reference: goNoContractMessage / goMultipleContractsMessage /
    # goForeignReceiverMessage in packages/runar-compiler/src/passes/01-parse-go.ts).
    GO_NO_CONTRACT_MESSAGE = "no Rúnar contract struct found in Go source"

    def self.go_multiple_contracts_message(first, second)
      "multiple Rúnar contract structs found in Go source: '#{first}' and '#{second}'; " \
        "exactly one struct may embed runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract"
    end

    # F-0274 -- every tier's .runar.go parser emits this verbatim.
    def self.go_predeclared_shadow_message(name)
      "'#{name}' shadows the predeclared constant '#{name}'; " \
        "shadowing true or false is not supported in .runar.go source, rename it"
    end

    # F-0272 -- every tier's .runar.go parser emits this verbatim.
    def self.go_receiver_shadow_message(name, receiver)
      "'#{name}' shadows the method receiver '#{receiver}' (names are compared after camelCase conversion); " \
        "shadowing the receiver is not supported in .runar.go source, rename it"
    end

    # F-0271 / F-0278 / F-0280 -- the type of an array composite literal is
    # checked against its elements, then dropped (ArrayLiteralExpr holds the
    # elements only). Every tier's .runar.go parser emits these verbatim.
    def self.go_array_literal_count_message(declared, listed)
      "array literal type declares length #{declared} but the literal lists #{listed}; " \
        "list every element in .runar.go source (Go fills omitted elements with zero values, Rúnar does not)"
    end

    GO_ARRAY_LITERAL_NESTING_MESSAGE =
      "array literal nesting does not match its type; each [N] of the type needs one level of { } in the literal"

    def self.go_array_literal_element_type_message(spelled)
      "unsupported array literal element type '#{spelled}' in .runar.go source"
    end

    # The diagnostic for a composite literal that does not match its type, or nil.
    def self.go_array_literal_problem(lit, dims, spelled)
      # Go spellings only: a Rúnar name (`bigint`) or `runar.int64` is not Go.
      bare = spelled.delete_prefix("runar.")
      if !go_map_type(bare).is_a?(PrimitiveType) || %w[bigint boolean void].include?(bare) ||
         %w[runar.int64 runar.bool].include?(spelled)
        return go_array_literal_element_type_message(spelled)
      end

      go_array_literal_mismatch(lit, dims)
    end

    # Compares a literal with the declared lengths, outermost first.
    def self.go_array_literal_mismatch(lit, dims)
      return go_array_literal_count_message(dims[0], lit.elements.length) if dims[0] != lit.elements.length

      lit.elements.each do |el|
        nested = el.is_a?(ArrayLiteralExpr)
        return GO_ARRAY_LITERAL_NESTING_MESSAGE if nested != (dims.length > 1)

        problem = nested ? go_array_literal_mismatch(el, dims[1..]) : nil
        return problem if problem
      end
      nil
    end

    # F-0743 -- every tier's .runar.go parser emits this verbatim.
    def self.go_else_newline_message
      "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source " \
        "(Go ends the if statement at a line break or ';')"
    end

    # F-0742 -- every tier's .runar.go parser emits this verbatim.
    def self.go_second_base_message(first, second)
      "a second Rúnar base embedding 'runar.#{second}' (after 'runar.#{first}'); " \
        "a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract"
    end

    # F-0273 -- every tier's .runar.go parser emits this verbatim.
    GO_EMBEDDED_FIELD = "embedded field in a contract struct is not supported in .runar.go source; " \
                        "embed exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract, by value and under the import name runar"

    # F-0273 -- every tier's .runar.go parser emits this verbatim.
    def self.go_pointer_base_message(base)
      "pointer embedding '*runar.#{base}' is not supported in .runar.go source; " \
        "embed the base by value: runar.#{base}"
    end

    def self.go_foreign_receiver_message(method, receiver_type, contract)
      "method '#{method}' has receiver type '#{receiver_type}', not the contract type '#{contract}'; " \
        "methods on other types are not allowed"
    end

    # -------------------------------------------------------------------------
    # N-056 -- ambiguous operator precedence (mirrors 01-parse-go.ts)
    # -------------------------------------------------------------------------
    #
    # Go: `* / % << >> & &^` > `+ - | ^` > comparisons > `&&` > `||`. C ladder
    # (this parser): MulDiv > AddSub > Shift > Comparison > Equality > BitAnd >
    # BitXor > BitOr > And > Or. For `x OP1 y OP2 z` a scheme groups left iff
    # prec(OP1) >= prec(OP2). The ordered (OP1 class, OP2 class) pairs on which
    # the schemes disagree: 23 class pairs, 72 operator pairs. `&^` lexes as
    # `&` over a prefix `^`, i.e. `&`.

    GO_PRECEDENCE_CLASS = {
      "*" => "mul", "/" => "mul", "%" => "mul",
      "<<" => "shift", ">>" => "shift",
      "&" => "and",
      "+" => "add", "-" => "add",
      "|" => "or", "^" => "xor",
      "<" => "rel", "<=" => "rel", ">" => "rel", ">=" => "rel",
      "===" => "eq", "!==" => "eq",
      "&&" => "land", "||" => "lor"
    }.freeze

    GO_AMBIGUOUS_PRECEDENCE_PAIRS = Set[
      %w[shift mul], %w[shift add],
      %w[and mul], %w[and shift], %w[and add], %w[and rel], %w[and eq],
      %w[add shift], %w[add and],
      %w[or add], %w[or xor], %w[or rel], %w[or eq],
      %w[xor add], %w[xor rel], %w[xor eq],
      %w[rel and], %w[rel or], %w[rel xor],
      %w[eq and], %w[eq or], %w[eq xor], %w[eq rel]
    ].freeze

    def self.go_ambiguous_precedence?(first, second)
      GO_AMBIGUOUS_PRECEDENCE_PAIRS.include?([GO_PRECEDENCE_CLASS[first], GO_PRECEDENCE_CLASS[second]])
    end

    def self.go_ambiguous_precedence_message(first, second)
      go = { "===" => "==", "!==" => "!=" }
      "ambiguous operator precedence in .runar.go: `a #{go.fetch(first, first)} b " \
        "#{go.fetch(second, second)} c` groups differently under Go precedence than in " \
        "Rúnar's other surfaces; add parentheses"
    end

    class GoParser
      include InputLimits::NestingCounter

      include GoTokens

      def initialize(file_name)
        @file_name = file_name
        @tokens = []
        @pos = 0
        @errors = []
        @self_names = Set.new
        @contract_name = ""
        @go_atoms = {}.compare_by_identity # N-056: expression operands
        # N-233: operand -> location of its first token, so the N-056 refusal
        # is anchored where the TS reference anchors it (the ambiguous
        # expression's leftmost operand).
        @go_starts = {}.compare_by_identity
        @bare_literal_ok = Set.new # N-448: token indexes of legal bare literals
        @runar_refs = [] # F-0187: every `runar.<member>` expression reference
      end

      attr_accessor :tokens, :pos, :errors

      # N-093: every `//runar:` directive in the file, in source order.
      attr_writer :directives

      # F-017: (source spelling, Rúnar name) of every declared identifier.
      attr_reader :declared

      # Convert a DECLARED identifier and record it for the F-017 collision
      # rule (see identifier_collision.rb).
      def declare(raw)
        name = Frontend.go_to_camel(raw)
        (@declared ||= []) << [raw, name]
        name
      end

      # -- Token helpers --------------------------------------------------

      def peek
        return @tokens[@pos] if @pos < @tokens.length

        GoToken.new(kind: TOK_EOF, value: "", line: 0, col: 0)
      end

      def peek_next
        idx = @pos + 1
        return @tokens[idx] if idx < @tokens.length

        GoToken.new(kind: TOK_EOF, value: "", line: 0, col: 0)
      end

      def advance
        tok = peek
        @pos += 1 if @pos < @tokens.length
        tok
      end

      def expect(kind)
        tok = advance
        if tok.kind != kind
          @errors << Frontend.expected_token(GoTokens, kind, tok, @file_name)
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

      def loc
        tok = peek
        SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)
      end

      def add_error(msg)
        @errors << Diagnostic.new(message: msg, severity: Severity::ERROR)
      end

      # F-0272: declare a parameter or local of the current method. A binding
      # whose camelCase name equals the receiver's is refused at the binding:
      # the receiver set has no lexical scope, so a selector on that binding
      # would otherwise be read as a contract property.
      #
      # F-0274: also refuses, in every func, a binding spelled `true` or
      # `false` (predeclared constants in Go, not keywords): every later
      # `true` / `false` would still be read as the literal.
      def declare_local(tok)
        if %w[true false].include?(tok.value)
          @errors << Diagnostic.new(
            message: Frontend.go_predeclared_shadow_message(tok.value),
            severity: Severity::ERROR,
            loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)
          )
        end
        recv = @receiver_name.to_s
        if !recv.empty? && recv != "_" && tok.value != "_" &&
           Frontend.go_to_camel(tok.value) == Frontend.go_to_camel(recv)
          @errors << Diagnostic.new(
            message: Frontend.go_receiver_shadow_message(tok.value, recv),
            severity: Severity::ERROR,
            loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)
          )
        end
        declare(tok.value)
      end

      # F-0187: the refusal for a contract function spelled like a
      # runar.-qualified call. The same sentence in all seven tiers.
      def self.runar_qualified_capture_message(func, member)
        "Contract function '#{func}' is spelled like 'runar.#{member}' (ignoring case and underscores); " \
          "a runar.-qualified call always names the runar package, never a contract function, " \
          "so the call is ambiguous; rename the function."
      end

      # F-0187: a runar.-qualified call never binds a contract function. In
      # Go, runar.X can only be the runar package's X, but the parsers drop
      # the qualifier, so a contract function spelled X captured the call in
      # some tiers (runar.PubKey(a) next to func PubKey, runar.Bn254FieldNegP
      # next to func Bn254FieldNegP) and not in others. Refuse every such
      # pair, comparing names ignoring case and underscores. A name spelled
      # like a built-in is left to F-0033's validator rule, which already
      # refuses it.
      def check_runar_qualified_capture(func_names)
        require_relative "validator"
        key = ->(name) { name.to_s.delete("_").downcase }
        builtin_keys = Frontend.builtin_lookalike_keys
        funcs = {}
        func_names.compact.each { |n| funcs[key.call(n)] ||= n }
        reported = Set.new
        @runar_refs.each do |member, loc|
          k = key.call(member)
          next unless funcs.key?(k) && !reported.include?(k) && !builtin_keys.include?(k)

          reported << k
          @errors << Diagnostic.new(message: self.class.runar_qualified_capture_message(funcs[k], member),
                                    severity: Severity::ERROR, loc: loc)
        end
      end

      # -- Top-level parsing -----------------------------------------------

      # F-0274 round 2: a package-scope `const` / `var` / `type` / `func` whose
      # name is `true` or `false` shadows the predeclared constant for the
      # whole file, and every later `true` / `false` would still be read as the
      # literal. The parser skips package-scope `const` / `var`, so they are
      # found here by a token scan at brace depth 0. Inside a `( ... )` group a
      # spec starts at the group's first token, after `;`, and at the first
      # token of a line when Go would have inserted a semicolon there.
      def check_package_scope_predeclared
        toks = @tokens
        is_name = ->(j) { j < toks.length && toks[j].kind == TOK_IDENT }
        ends_statement = lambda do |t|
          [TOK_IDENT, TOK_NUMBER, TOK_HEXSTRING, TOK_STRING, TOK_BACKTICK, TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE].include?(t.kind)
        end
        check_names = lambda do |j|
          next unless is_name.call(j)
          loop do
            if %w[true false].include?(toks[j].value)
              @errors << Diagnostic.new(
                message: Frontend.go_predeclared_shadow_message(toks[j].value),
                severity: Severity::ERROR,
                loc: SourceLocation.new(file: @file_name, line: toks[j].line, column: toks[j].col)
              )
            end
            break unless j + 2 < toks.length && toks[j + 1].kind == TOK_COMMA && is_name.call(j + 2)

            j += 2
          end
        end
        depth = 0
        i = 0
        while i < toks.length
          t = toks[i]
          depth += 1 if t.kind == TOK_LBRACE
          depth -= 1 if t.kind == TOK_RBRACE
          if depth.zero? && t.kind == TOK_IDENT
            if t.value == "func" && is_name.call(i + 1)
              check_names.call(i + 1)
            elsif %w[const var type].include?(t.value)
              if i + 1 < toks.length && toks[i + 1].kind == TOK_LPAREN
                pd = 1
                spec_start = true
                j = i + 2
                while j < toks.length && pd.positive?
                  u = toks[j]
                  prev = toks[j - 1]
                  check_names.call(j) if pd == 1 && (spec_start || (u.line > prev.line && ends_statement.call(prev)))
                  spec_start = false
                  if u.kind == TOK_LPAREN
                    pd += 1
                  elsif u.kind == TOK_RPAREN
                    pd -= 1
                  elsif u.kind == TOK_SEMICOLON && pd == 1
                    spec_start = true
                  end
                  i = j
                  j += 1
                end
              else
                check_names.call(i + 1)
              end
            end
          end
          i += 1
        end
      end

      # F-0717: refuse a line that starts by continuing the line above, and a
      # statement on the line of the `}` before it. F-0793, F-0038: refuse
      # `const` and `var (` inside a method.
      def check_line_breaks
        ends = [TOK_IDENT, TOK_NUMBER, TOK_HEXSTRING, TOK_STRING, TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE]
        goes_on = [
          TOK_PLUS, TOK_MINUS, TOK_STAR, TOK_SLASH, TOK_PERCENT, TOK_AMP,
          TOK_PIPE, TOK_CARET, TOK_LSHIFT, TOK_RSHIFT, TOK_AMPAMP, TOK_PIPEPIPE,
          TOK_EQEQ, TOK_NOTEQ, TOK_LT, TOK_LTEQ, TOK_GT, TOK_GTEQ,
          TOK_DOT, TOK_COMMA, TOK_LPAREN, TOK_LBRACKET, TOK_LBRACE, TOK_ASSIGN,
          TOK_COLONEQ, TOK_PLUSEQ, TOK_MINUSEQ, TOK_STAREQ, TOK_SLASHEQ, TOK_PERCENTEQ,
          TOK_PLUSPLUS, TOK_MINUSMINUS
        ]
        depth = 0
        prev = nil
        # Every keyword but `return`, `break`, `continue` and `fallthrough`
        # leaves its statement open.
        open_words = %w[case chan const default defer else for func go goto if import interface map package range
                        select struct switch type var]
        name = ->(tok) { tok&.kind == TOK_IDENT && !open_words.include?(tok.value) }
        calls = [] # per open `(` or `[`: is it a call's, whose missing `,` the argument parser refuses
        @tokens.each do |t|
          calls.push(t.kind == TOK_LPAREN && name.call(prev)) if [TOK_LPAREN, TOK_LBRACKET].include?(t.kind)
          closes = [TOK_RPAREN, TOK_RBRACKET].include?(t.kind) && !calls.pop && depth.positive?
          if prev && t.line > prev.line && ends.include?(prev.kind) && (prev.kind != TOK_IDENT || name.call(prev)) &&
             (goes_on.include?(t.kind) || closes)
            @errors << Frontend.lex_error(GO_LINE_BREAK, @file_name, t.line, t.col)
          end
          word = t.kind == TOK_IDENT ? t.value : nil
          prev_word = prev&.kind == TOK_IDENT ? prev.value : nil
          refused = if prev_word == "return" && t.line > prev.line && ![TOK_RBRACE, TOK_SEMICOLON, TOK_EOF].include?(t.kind)
                      GO_RETURN_LINE_BREAK
                    elsif depth.positive? && word == "const"
                      GO_LOCAL_CONST
                    elsif depth.positive? && prev_word == "var" && t.kind == TOK_LPAREN
                      GO_VAR_GROUP
                    elsif prev&.kind == TOK_RBRACE && t.line == prev.line && word && word != "else"
                      GO_GLUED_STATEMENTS
                    end
          @errors << Frontend.lex_error(refused, @file_name, t.line, t.col) if refused
          depth += 1 if t.kind == TOK_LBRACE
          depth -= 1 if t.kind == TOK_RBRACE
          prev = t
        end
      end

      def parse_contract
        check_package_scope_predeclared
        check_line_breaks
        # Skip `package contract`
        if check_ident("package")
          advance
          advance if check(TOK_IDENT)
          advance while check(TOK_SEMICOLON)
        end

        # Skip imports
        skip_imports

        structs = []
        funcs = []

        # Parse top-level declarations
        while !check(TOK_EOF)
          if check(TOK_SEMICOLON)
            advance
          elsif check_ident("type") && @tokens[@pos + 2]&.kind == TOK_IDENT && @tokens[@pos + 2].value == "struct"
            structs << parse_struct_decl
          elsif check_ident("func")
            funcs << parse_func_decl
          elsif check_ident("type") || check_ident("const") || check_ident("var")
            skip_ignored_decl
          else
            refuse_non_declaration
          end
        end
        report_stray_directives
        check_runar_qualified_capture(funcs.map { |f| f[:go_name] })

        # F-010: the contract is THE struct embedding a Rúnar base class --
        # never "the last struct in the file". Any other struct is ignored,
        # and a method whose receiver is not the contract type is refused:
        # before this rule an exported method on a helper type became a
        # public entry point.
        contracts = structs.select { |st| st[:embeds_base] }
        if contracts.empty?
          add_error(Frontend::GO_NO_CONTRACT_MESSAGE)
          return nil
        end
        contract_struct = contracts.first
        contracts.drop(1).each do |extra|
          add_error(Frontend.go_multiple_contracts_message(contract_struct[:name], extra[:name]))
        end
        @contract_name = contract_struct[:name]
        parent_class = contract_struct[:parent_class]
        properties = contract_struct[:properties].dup
        methods = []
        funcs.each do |f|
          if !f[:receiver_type].nil? && f[:receiver_type] != @contract_name
            add_error(Frontend.go_foreign_receiver_message(f[:go_name], f[:receiver_type], @contract_name))
            next
          end
          # N-018: a free `init`/`main` is not an ordinary private helper.
          # Real Go reserves both names for the package initializer / entry
          # point, which can never be called as a function.
          next if f[:receiver_type].nil? && %w[init main].include?(f[:go_name])

          if f[:method].name == "init" && f[:go_name] != "init" && f[:method].params.empty?
            @errors << Diagnostic.new(message: ConstructorWrites::INIT_EXPORTED_MESSAGE,
                                      severity: Severity::ERROR, loc: f[:method].source_location)
            next
          end

          methods << f[:method]
        end

        # Process init() method: extract property initializers
        final_methods = []
        methods.each do |m|
          if m.name == "init" && m.params.empty?
            # Extract property assignments as initializers
            m.body.each do |stmt|
              applied = false
              if stmt.is_a?(AssignmentStmt) && stmt.target.is_a?(PropertyAccessExpr)
                prop_name = stmt.target.property
                properties.each_with_index do |prop, idx|
                  if prop.name == prop_name
                    properties[idx] = PropertyNode.new(
                      name: prop.name,
                      type: prop.type,
                      readonly: prop.readonly,
                      initializer: stmt.value,
                      source_location: prop.source_location,
                      synthetic_array_chain: prop.synthetic_array_chain,
                      embed_always: prop.embed_always
                    )
                    applied = true
                    break
                  end
                end
              end
              next if applied

              @errors << Diagnostic.new(message: ConstructorWrites::INIT_STATEMENT_MESSAGE,
                                        severity: Severity::ERROR, loc: stmt.source_location)
            end
          else
            final_methods << m
          end
        end

        # Build auto-generated constructor, anchored at the contract's `struct`
        # keyword (N-490), not a fake 1:0.
        default_loc = contract_struct[:struct_loc]
        uninit_props = properties.reject { |p| p.initializer }

        super_call = ExpressionStmt.new(
          expr: CallExpr.new(
            callee: Identifier.new(name: "super"),
            args: uninit_props.map { |p| Identifier.new(name: p.name) }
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

        constructor = MethodNode.new(
          name: "constructor",
          params: uninit_props.map { |p| ParamNode.new(name: p.name, type: p.type) },
          body: [super_call] + assignments,
          visibility: "public",
          source_location: default_loc
        )

        contract_name = @contract_name.empty? ? "UnnamedContract" : @contract_name

        ContractNode.new(
          name: contract_name,
          parent_class: parent_class,
          properties: properties,
          constructor: constructor,
          methods: final_methods,
          source_file: @file_name
        )
      end

      # -- Import skipping -------------------------------------------------

      def skip_imports
        while check_ident("import")
          advance
          if check(TOK_LPAREN)
            # import ( ... )
            advance
            while !check(TOK_RPAREN) && !check(TOK_EOF)
              advance
            end
            advance if check(TOK_RPAREN)
          else
            # import ident "string"
            advance if check(TOK_IDENT) || check(TOK_DOT)
            advance if check(TOK_STRING) || check(TOK_HEXSTRING)
          end
          advance while check(TOK_SEMICOLON)
        end
      end

      # F-0256: consume one package-scope `const` / `var` / non-contract `type`
      # declaration, up to a `;` or a line break where Go inserts one. A
      # declaration that starts inside it means that it is unfinished: that is
      # refused, or the declaration would vanish with it.
      def skip_ignored_decl
        first = advance
        prev = first
        depth = 0
        loop do
          tok = peek
          complete = !prev.equal?(first) &&
                     [TOK_IDENT, TOK_NUMBER, TOK_HEXSTRING, TOK_STRING, TOK_BACKTICK, TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE].include?(prev.kind)
          return if depth.zero? && complete && tok.line > prev.line

          closes = [TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE].include?(tok.kind)
          if tok.kind == TOK_EOF || (depth.zero? && (closes || tok.kind == TOK_SEMICOLON))
            refuse_unfinished_decl(first) if depth.positive? || !complete
            return
          end
          if starts_func_decl? ||
             (depth.zero? && tok.kind == TOK_IDENT && %w[type const var import package].include?(tok.value))
            refuse_unfinished_decl(first)
            return
          end
          if [TOK_LPAREN, TOK_LBRACKET, TOK_LBRACE].include?(tok.kind)
            depth += 1
          elsif closes
            depth -= 1
          end
          prev = advance
        end
      end

      # F-0256: at `func Name` or `func (...) Name(`, which only a declaration has.
      def starts_func_decl?
        return false unless check_ident("func")

        i = @pos + 1
        return @tokens[i]&.kind == TOK_IDENT unless @tokens[i]&.kind == TOK_LPAREN

        depth = 0
        loop do
          kind = @tokens[i]&.kind
          return false if kind.nil? || kind == TOK_EOF

          depth += 1 if kind == TOK_LPAREN
          depth -= 1 if kind == TOK_RPAREN
          i += 1
          break if depth.zero?
        end
        @tokens[i]&.kind == TOK_IDENT && @tokens[i + 1]&.kind == TOK_LPAREN
      end

      def refuse_unfinished_decl(first)
        found = check(TOK_EOF) ? "end of file" : peek.value
        @errors << Diagnostic.new(
          message: "unexpected #{found} in the #{first.value} declaration at line #{first.line}",
          severity: Severity::ERROR, loc: loc
        )
      end

      # F-0256: the current token begins no top-level declaration. Report it, as
      # go/parser does, and resume at the next one. It used to be skipped, so a
      # stray `}` ended a method early and the statements after it, a signature
      # check included, vanished.
      def refuse_non_declaration
        @errors << Diagnostic.new(message: "expected declaration, found #{peek.value}", severity: Severity::ERROR, loc: loc)
        advance
        advance until check(TOK_EOF) || (check(TOK_IDENT) && %w[func type const var].include?(peek.value))
      end

      # -- Struct declaration -----------------------------------------------

      # F-0273: refuse every embedded field of a contract struct that is not
      # exactly `runar.<Base>` by value. A stateful base under a second import
      # name compiled as a stateless contract in four tiers. The parser is at the
      # first token of the body and does not move. A struct without a base is
      # left alone: it is not the contract (F-010).
      def refuse_other_embeds
        kind = ->(i) { @tokens[i]&.kind || TOK_EOF }
        # A field ends where Go puts a `;`: at the line break after such a token.
        breaks = lambda do |i|
          @tokens[i] && @tokens[i].line > @tokens[i - 1].line &&
            [TOK_IDENT, TOK_NUMBER, TOK_HEXSTRING, TOK_STRING, TOK_BACKTICK, TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE].include?(kind.(i - 1))
        end
        ends = ->(i) { [TOK_EOF, TOK_SEMICOLON, TOK_RBRACE, TOK_STRING, TOK_BACKTICK].include?(kind.(i)) || breaks.(i) }
        base = lambda do |i|
          @tokens[i]&.value == "runar" && kind.(i + 1) == TOK_DOT &&
            %w[SmartContract StatefulSmartContract UnsafeSmartContract].include?(@tokens[i + 2]&.value)
        end
        refused = []
        has_base = false
        i = @pos
        until [TOK_RBRACE, TOK_EOF].include?(kind.(i))
          if kind.(i) == TOK_SEMICOLON
            i += 1
            next
          end
          embedded = true # or no field at all
          if [TOK_STRING, TOK_BACKTICK].include?(kind.(i))
            embedded = false # the tag of an embedded base
          elsif kind.(i) == TOK_STAR && base.(i + 1)
            has_base = true
            embedded = false # go_pointer_base_message
          elsif kind.(i) == TOK_IDENT && kind.(i + 1) == TOK_DOT
            has_base ||= base.(i)
            embedded = !base.(i) || !ends.(i + 3)
          elsif kind.(i) == TOK_IDENT
            # `Name[int]` is embedded, `Name [2]int` is not.
            last = i + 1
            if kind.(last) == TOK_LBRACKET && !breaks.(last)
              last += 1 until [TOK_RBRACKET, TOK_RBRACE, TOK_EOF].include?(kind.(last))
              last += 1 if kind.(last) == TOK_RBRACKET
            end
            embedded = ends.(last)
          end
          refused << @tokens[i] if embedded
          depth = 0
          until kind.(i) == TOK_EOF
            has_base = true if embedded && base.(i) # `(runar.<Base>)`
            depth += 1 if [TOK_LPAREN, TOK_LBRACKET, TOK_LBRACE].include?(kind.(i))
            depth -= 1 if [TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE].include?(kind.(i))
            i += 1
            break if depth <= 0 && ([TOK_SEMICOLON, TOK_RBRACE, TOK_EOF].include?(kind.(i)) || breaks.(i))
          end
        end
        return unless has_base

        refused.each do |tok|
          @errors << Diagnostic.new(message: Frontend::GO_EMBEDDED_FIELD, severity: Severity::ERROR,
                                    loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
        end
      end

      def parse_struct_decl
        expect_ident("type")
        name_tok = expect(TOK_IDENT)
        name = name_tok.value
        struct_loc = loc
        expect_ident("struct")
        expect(TOK_LBRACE)

        refuse_other_embeds
        parent_class = "SmartContract"
        embeds_base = false
        first_base = nil # F-0742
        properties = []

        while !check(TOK_RBRACE) && !check(TOK_EOF)
          prop_loc = loc

          # Check for embedded type:
          # runar.SmartContract / runar.StatefulSmartContract / runar.UnsafeSmartContract
          if check_ident("runar") && peek_next.kind == TOK_DOT
            advance # skip 'runar'
            advance # skip '.'
            embed_name = expect(TOK_IDENT).value
            parent_class = "StatefulSmartContract" if embed_name == "StatefulSmartContract"
            parent_class = "UnsafeSmartContract" if embed_name == "UnsafeSmartContract"
            if %w[SmartContract StatefulSmartContract UnsafeSmartContract].include?(embed_name)
              embeds_base = true
              # F-0742: a second recognized base embedding is refused.
              if first_base
                @errors << Diagnostic.new(
                  message: Frontend.go_second_base_message(first_base, embed_name),
                  severity: Severity::ERROR,
                  loc: prop_loc
                )
              else
                first_base = embed_name
              end
            end
            next
          end

          # F-0273: a pointer embedding of a base is refused. It counts as the
          # base from here on, so the refusal is the only diagnostic for it.
          if check(TOK_STAR) && @tokens[@pos + 1]&.value == "runar" && @tokens[@pos + 2]&.kind == TOK_DOT &&
             %w[SmartContract StatefulSmartContract UnsafeSmartContract].include?(@tokens[@pos + 3]&.value)
            parent_class = @tokens[@pos + 3].value
            embeds_base = true
            @errors << Diagnostic.new(
              message: Frontend.go_pointer_base_message(parent_class), severity: Severity::ERROR, loc: prop_loc
            )
            4.times { advance }
            next
          end

          # Property: Name Type [`runar:"readonly"`]
          # Handle comma-separated field names: X, Y runar.Bigint
          field_names = []
          field_names << expect(TOK_IDENT).value

          while check(TOK_COMMA)
            advance
            field_names << expect(TOK_IDENT).value
          end

          # Parse type
          prop_type = parse_go_type

          # Check for struct tag. The `runar` key holds comma-separated
          # options (N-093): `readonly`, and `embedAlways` -- the native
          # spelling of the `@embedAlways` directive -- in any order.
          readonly = false
          embed_always = false
          if check(TOK_BACKTICK)
            # F-0425: any other tag is refused. A misspelled key or option used
            # to be dropped, which made the field mutable state.
            tag_value = peek.value
            runar_tag = tag_value.match(/\A\s*runar:"([^"]*)"\s*\z/)
            # `runar:""` spells a mutable field: "".split(",", -1) is [] in Ruby.
            options = runar_tag ? runar_tag[1].strip.split(",", -1).map(&:strip) : [""]
            if (options - %w[readonly embedAlways]).empty?
              readonly = options.include?("readonly")
              embed_always = options.include?("embedAlways")
            else
              @errors << Diagnostic.new(
                message: "unsupported struct tag `#{tag_value}` " \
                         '(expected runar:"readonly", runar:"embedAlways" or both in one tag)',
                severity: Severity::ERROR, loc: loc
              )
            end
            advance
          elsif check(TOK_STRING)
            # F-0425: a double-quoted tag is refused: the compilers read it differently.
            @errors << Diagnostic.new(message: "unsupported struct tag: a contract field's tag must be written in backquotes",
                                      severity: Severity::ERROR, loc: loc)
            advance
          end

          field_names.each do |field_name|
            properties << PropertyNode.new(
              name: declare(field_name),
              type: prop_type,
              readonly: readonly,
              embed_always: embed_always,
              source_location: prop_loc
            )
          end
        end
        expect(TOK_RBRACE)

        { name: name, parent_class: parent_class, properties: properties, embeds_base: embeds_base, struct_loc: struct_loc }
      end

      def expect_ident(value)
        tok = advance
        if tok.kind != TOK_IDENT || tok.value != value
          add_error("line #{tok.line}: expected '#{value}', got #{tok.value.inspect}")
        end
        tok
      end

      # -- Type parsing -----------------------------------------------------

      def parse_go_type
        # Handle runar.TypeName
        if check_ident("runar") && peek_next.kind == TOK_DOT
          advance # skip 'runar'
          advance # skip '.'
          type_name = expect(TOK_IDENT).value
          return Frontend.go_map_type(type_name)
        end

        # Handle bare types: bool, int, etc.
        if check(TOK_IDENT)
          type_name = advance.value
          return Frontend.go_map_type(type_name)
        end

        # Handle array types: [N]Type
        if check(TOK_LBRACKET)
          advance
          length_tok = expect(TOK_NUMBER)
          length = begin
            Integer(length_tok.value, 10)
          rescue ArgumentError
            0
          end
          expect(TOK_RBRACKET)
          element = nested { parse_go_type }
          return FixedArrayType.new(element: element, length: length)
        end

        # Fallback
        advance
        CustomType.new(name: "unknown")
      end

      # -- Function/method declaration --------------------------------------

      # N-093: the flag specs of the `//runar:sighash` directives attached to
      # the declaration starting at token +token_index+ (nil for a malformed
      # one).
      def take_sighash_directives(token_index)
        specs = []
        (@directives || []).each do |d|
          next if d[:token_index] != token_index || d[:name] != "sighash"

          (@consumed_directives ||= Set.new.compare_by_identity) << d
          specs << (d[:args].empty? || d[:args].match?(/\A[ \t][A-Za-z0-9_| \t]*\z/) ? d[:args] : nil)
        end
        specs
      end

      # N-093: refuse every directive that is unknown or attached to no func.
      def report_stray_directives
        consumed = @consumed_directives || Set.new.compare_by_identity
        (@directives || []).each do |d|
          next if consumed.include?(d)

          msg = if d[:name] == "sighash"
                  SighashDirective.lost_directive_message("@sighash")
                else
                  SighashDirective.unknown_go_directive_message(d[:name] + d[:args])
                end
          @errors << Diagnostic.new(
            message: msg, severity: Severity::ERROR,
            loc: SourceLocation.new(file: @file_name, line: d[:line], column: d[:column])
          )
        end
      end

      def parse_func_decl
        location = loc
        # N-093: the `//runar:sighash` directives directly above this func.
        func_token_index = @pos
        expect_ident("func")

        # Check for receiver: (c *Type)
        has_receiver = false
        recv_name = ""
        receiver_type = nil

        if check(TOK_LPAREN)
          advance # '('
          recv_name = expect(TOK_IDENT).value
          # Skip '*'
          if check(TOK_STAR)
            advance
          end
          # Type name. An unnamed receiver `(Type)` has only the type.
          receiver_type = ""
          if check(TOK_IDENT)
            receiver_type = advance.value
          elsif check(TOK_RPAREN)
            receiver_type = recv_name
            recv_name = ""
          end
          expect(TOK_RPAREN)
          has_receiver = true
        end

        # Method/function name
        func_name = expect(TOK_IDENT).value

        # Set receiver name for this method
        @self_names = has_receiver ? Set.new([recv_name]) : Set.new
        @receiver_name = recv_name

        # Parameters
        expect(TOK_LPAREN)
        params = []
        while !check(TOK_RPAREN) && !check(TOK_EOF)
          # Handle grouped params: x, y runar.Bigint
          param_names = []
          param_names << expect(TOK_IDENT)

          while check(TOK_COMMA)
            saved_pos = @pos
            advance # skip ','

            # Check if this looks like a type (runar.X or bare type)
            if check(TOK_IDENT)
              if peek.value == "runar"
                # This is the type for the current group - don't consume
                @pos = saved_pos
                break
              end
              # Check what follows: if it's a comma or ), it's another name
              next_tok_kind = peek_next.kind
              if next_tok_kind == TOK_COMMA || next_tok_kind == TOK_RPAREN
                param_names << expect(TOK_IDENT)
              else
                param_names << expect(TOK_IDENT)
              end
            else
              @pos = saved_pos
              break
            end
          end

          # Parse type
          p_type = parse_go_type

          param_names.each do |p_tok|
            params << ParamNode.new(name: declare_local(p_tok), type: p_type)
          end

          match_tok(TOK_COMMA)
        end
        expect(TOK_RPAREN)

        # Optional return type
        declared_ret = nil
        unless check(TOK_LBRACE)
          # N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
          ret_type = parse_go_type
          Frontend.reject_unknown_return_type(@errors, ret_type, func_name, location,
                                          has_receiver && !func_name.empty? &&
                                          func_name[0] == func_name[0].upcase &&
                                          func_name[0] != func_name[0].downcase)
          declared_ret = Frontend.declared_return_type(ret_type)
        end

        # Body
        expect(TOK_LBRACE)
        body = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          skip_statement_separators
          break if check(TOK_RBRACE) || check(TOK_EOF)

          body << parse_statement
        end
        expect(TOK_RBRACE)

        # Determine visibility: capitalized = public, lowercase = private
        is_exported = !func_name.empty? &&
                      func_name[0] == func_name[0].upcase &&
                      func_name[0] != func_name[0].downcase
        visibility = is_exported && has_receiver ? "public" : "private"

        # Standalone functions (no receiver) are always private
        visibility = "private" unless has_receiver

        # Convert method name from Go PascalCase to Runar camelCase
        name = declare(func_name)

        sighash = SighashDirective.resolve_native_sighash(
          name, visibility == "public", take_sighash_directives(func_token_index)
        )
        if sighash && sighash[:error]
          @errors << Diagnostic.new(message: sighash[:error], severity: Severity::ERROR, loc: location)
        end

        method = MethodNode.new(
          name: name,
          params: params,
          body: body,
          visibility: visibility,
          source_location: location,
          sighash_type: sighash && sighash[:value],
          return_type: declared_ret
        )
        # F-010: parse_contract checks receiver_type against the contract.
        { method: method, go_name: func_name, receiver_type: receiver_type }
      end

      # -- Statement parsing -------------------------------------------------

      def parse_statement
        nested { parse_statement_inner }
      end

      # N-154: a `;` that ends a statement on the same line separates it from
      # the next one (`a := 1; b := 2`, `runar.Assert(x);`), as go/parser
      # accepts. Any other `;` -- after another `;`, or on a later line than
      # the statement it would end (where Go has already inserted one) -- is
      # an EMPTY statement, which stays refused (N-153) with the TS
      # reference's diagnostic. Called before every statement of a block
      # (so a `;` right after `{` is refused too), never in a `for` header.
      def skip_statement_separators
        before = @pos.positive? ? @tokens[@pos - 1] : nil
        if before && before.line == peek.line && ![TOK_LBRACE, TOK_RBRACE, TOK_SEMICOLON].include?(before.kind) &&
           ![TOK_RBRACE, TOK_SEMICOLON, TOK_EOF].include?(peek.kind)
          @errors << Frontend.lex_error(GO_GLUED_STATEMENTS, @file_name, peek.line, peek.col)
        end
        while check(TOK_SEMICOLON)
          prev = @pos.positive? ? @tokens[@pos - 1] : nil
          separates = !prev.nil? &&
                      prev.kind != TOK_LBRACE && prev.kind != TOK_SEMICOLON &&
                      prev.line == peek.line
          add_error("Unexpected token in expression: ';'") unless separates
          advance
        end
      end

      def parse_statement_inner
        location = loc

        # F-0743: an `else` cannot start a statement. One that does was cut off
        # from its if by a `;` (`}; else if ...`), and used to be read as an
        # identifier statement `else` followed by a separate if.
        if check_ident("else")
          else_tok = peek
          @errors << Diagnostic.new(
            message: Frontend.go_else_newline_message,
            severity: Severity::ERROR,
            loc: SourceLocation.new(file: @file_name, line: else_tok.line, column: else_tok.col)
          )
          advance
          return parse_statement
        end

        # N-153: a `{` cannot start a statement (no block statement, and not a
        # brace composite literal). Refuse it, as the TS reference does, and
        # skip the balanced braces.
        if check(TOK_LBRACE)
          add_error("Unexpected token in expression: '{'")
          depth = 0
          loop do
            kind = advance.kind
            depth += 1 if kind == TOK_LBRACE
            depth -= 1 if kind == TOK_RBRACE
            break if depth <= 0 || check(TOK_EOF)
          end
          return ExpressionStmt.new(expr: BigIntLiteral.new(value: 0), source_location: location)
        end

        # return
        if check_ident("return")
          advance
          value = nil
          # N-154: a `;` separator also ends a bare return.
          if !check(TOK_RBRACE) && !check(TOK_EOF) && !check(TOK_SEMICOLON)
            value = parse_expression
          end
          return ReturnStmt.new(value: value, source_location: location)
        end

        # if
        if check_ident("if")
          return parse_if_statement
        end

        # for
        if check_ident("for")
          return parse_for_statement
        end

        # var declaration: var name Type = expr, or var name = expr. A `const`
        # was refused by check_line_breaks and is read as a `var`.
        if check_ident("var") || check_ident("const")
          advance
          var_name = declare_local(expect(TOK_IDENT))
          var_type = check(TOK_ASSIGN) ? nil : parse_go_type
          expect(TOK_ASSIGN)
          init = parse_expression
          return VariableDeclStmt.new(
            name: var_name,
            type: var_type,
            mutable: true,
            init: init,
            source_location: location
          )
        end

        # Short variable declaration: name := expr
        if check(TOK_IDENT) && peek_next.kind == TOK_COLONEQ
          var_name = declare_local(advance)
          advance # skip ':='
          init = parse_expression
          return VariableDeclStmt.new(
            name: var_name,
            mutable: true,
            init: init,
            source_location: location
          )
        end

        # Expression statement (including assignments, inc/dec, calls)
        expr = parse_expression

        # Assignment: expr = expr
        if match_tok(TOK_ASSIGN)
          value = parse_expression
          return AssignmentStmt.new(target: expr, value: value, source_location: location)
        end

        # Compound assignments
        compound_ops = {
          TOK_PLUSEQ    => "+",
          TOK_MINUSEQ   => "-",
          TOK_STAREQ    => "*",
          TOK_SLASHEQ   => "/",
          TOK_PERCENTEQ => "%",
        }
        compound_ops.each do |kind, bin_op|
          if match_tok(kind)
            rhs = parse_expression
            return AssignmentStmt.new(
              target: expr,
              value: BinaryExpr.new(op: bin_op, left: expr, right: rhs),
              source_location: location
            )
          end
        end

        # Postfix ++ / -- as statements
        if match_tok(TOK_PLUSPLUS)
          return ExpressionStmt.new(
            expr: IncrementExpr.new(operand: expr, prefix: false),
            source_location: location
          )
        end
        if match_tok(TOK_MINUSMINUS)
          return ExpressionStmt.new(
            expr: DecrementExpr.new(operand: expr, prefix: false),
            source_location: location
          )
        end

        ExpressionStmt.new(expr: expr, source_location: location)
      end

      def parse_if_statement
        location = loc
        expect_ident("if")

        # Go if condition has no parentheses
        condition = parse_expression
        expect(TOK_LBRACE)
        then_block = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          skip_statement_separators
          break if check(TOK_RBRACE) || check(TOK_EOF)

          then_block << parse_statement
        end
        expect(TOK_RBRACE)

        else_block = []
        if check_ident("else")
          # F-0743: Go ends the if statement at a line break after `}` (an
          # inserted `;`, if any, sits between them), so an `else` on a later
          # line is not this statement's branch.
          j = @pos - 1
          j -= 1 while j > 0 && @tokens[j].kind == TOK_SEMICOLON
          else_tok = peek
          if else_tok.line != @tokens[j].line
            @errors << Diagnostic.new(
              message: Frontend.go_else_newline_message,
              severity: Severity::ERROR,
              loc: SourceLocation.new(file: @file_name, line: else_tok.line, column: else_tok.col)
            )
          end
          advance
          if check_ident("if")
            # else if -- parse as nested if_statement in the else branch
            else_block = [nested { parse_if_statement }]
          else
            expect(TOK_LBRACE)
            while !check(TOK_RBRACE) && !check(TOK_EOF)
              skip_statement_separators
              break if check(TOK_RBRACE) || check(TOK_EOF)

              else_block << parse_statement
            end
            expect(TOK_RBRACE)
          end
        end

        IfStmt.new(
          condition: condition,
          then: then_block,
          else_: else_block,
          source_location: location
        )
      end

      def parse_for_statement
        location = loc
        expect_ident("for")

        # Init: i := 0 (or var i int = 0)
        if check_ident("var")
          init_stmt = parse_statement
        else
          # Short variable declaration: name := expr
          init_name = declare_local(expect(TOK_IDENT))
          expect(TOK_COLONEQ)
          init_value = parse_expression
          init_stmt = VariableDeclStmt.new(
            name: init_name,
            mutable: true,
            init: init_value,
            source_location: location
          )
        end

        expect(TOK_SEMICOLON)

        # Condition
        condition = parse_expression
        expect(TOK_SEMICOLON)

        # Update: i++ or i-- or expr
        update_expr = parse_expression

        if match_tok(TOK_PLUSPLUS)
          update = ExpressionStmt.new(
            expr: IncrementExpr.new(operand: update_expr, prefix: false),
            source_location: location
          )
        elsif match_tok(TOK_MINUSMINUS)
          update = ExpressionStmt.new(
            expr: DecrementExpr.new(operand: update_expr, prefix: false),
            source_location: location
          )
        elsif match_tok(TOK_PLUSEQ)
          rhs = parse_expression
          update = AssignmentStmt.new(
            target: update_expr,
            value: BinaryExpr.new(op: "+", left: update_expr, right: rhs),
            source_location: location
          )
        elsif match_tok(TOK_MINUSEQ)
          rhs = parse_expression
          update = AssignmentStmt.new(
            target: update_expr,
            value: BinaryExpr.new(op: "-", left: update_expr, right: rhs),
            source_location: location
          )
        else
          update = ExpressionStmt.new(expr: update_expr, source_location: location)
        end

        expect(TOK_LBRACE)
        body = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          skip_statement_separators
          break if check(TOK_RBRACE) || check(TOK_EOF)

          body << parse_statement
        end
        expect(TOK_RBRACE)

        ForStmt.new(
          init: init_stmt,
          condition: condition,
          update: update,
          body: body,
          source_location: location
        )
      end

      # -- Expression parsing (precedence climbing) -------------------------

      def parse_expression
        nested { parse_expression_inner }
      end

      def parse_expression_inner
        expr = parse_or
        # N-056: refuse an unparenthesised operand edge that groups differently
        # under Go precedence; nested ( ... ) groups were checked by their own
        # parse_expression call and are atoms here.
        atoms = @go_atoms
        work = [expr]
        until work.empty?
          e = work.pop
          next if !e.is_a?(BinaryExpr) || atoms.key?(e)

          edges = []
          edges << [e.left, e.left.op, e.op] if e.left.is_a?(BinaryExpr) && !atoms.key?(e.left)
          edges << [e.right, e.op, e.right.op] if e.right.is_a?(BinaryExpr) && !atoms.key?(e.right)
          edges.each do |child, first, second|
            if Frontend.go_ambiguous_precedence?(first, second)
              leftmost = e
              leftmost = leftmost.left while leftmost.is_a?(BinaryExpr) && !atoms.key?(leftmost)
              @errors << Diagnostic.new(
                message: Frontend.go_ambiguous_precedence_message(first, second),
                severity: Severity::ERROR,
                loc: @go_starts[leftmost]
              )
              return expr
            end
            work << child
          end
        end
        expr
      end

      def parse_or
        start = loc
        left = parse_and
        while match_tok(TOK_PIPEPIPE)
          left = BinaryExpr.new(op: "||", left: left, right: parse_and, source_location: start)
        end
        left
      end

      def parse_and
        start = loc
        left = parse_bit_or
        while match_tok(TOK_AMPAMP)
          left = BinaryExpr.new(op: "&&", left: left, right: parse_bit_or, source_location: start)
        end
        left
      end

      def parse_bit_or
        start = loc
        left = parse_bit_xor
        while check(TOK_PIPE) && !(@pos + 1 < @tokens.length && @tokens[@pos + 1].kind == TOK_PIPE)
          advance
          left = BinaryExpr.new(op: "|", left: left, right: parse_bit_xor, source_location: start)
        end
        left
      end

      def parse_bit_xor
        start = loc
        left = parse_bit_and
        while match_tok(TOK_CARET)
          left = BinaryExpr.new(op: "^", left: left, right: parse_bit_and, source_location: start)
        end
        left
      end

      def parse_bit_and
        start = loc
        left = parse_equality
        while check(TOK_AMP) && !(@pos + 1 < @tokens.length && @tokens[@pos + 1].kind == TOK_AMP)
          advance
          left = BinaryExpr.new(op: "&", left: left, right: parse_equality, source_location: start)
        end
        left
      end

      def parse_equality
        start = loc
        left = parse_comparison
        loop do
          if match_tok(TOK_EQEQ)
            left = BinaryExpr.new(op: "===", left: left, right: parse_comparison, source_location: start)
          elsif match_tok(TOK_NOTEQ)
            left = BinaryExpr.new(op: "!==", left: left, right: parse_comparison, source_location: start)
          else
            break
          end
        end
        left
      end

      def parse_comparison
        start = loc
        left = parse_shift
        loop do
          if match_tok(TOK_LT)
            left = BinaryExpr.new(op: "<", left: left, right: parse_shift, source_location: start)
          elsif match_tok(TOK_LTEQ)
            left = BinaryExpr.new(op: "<=", left: left, right: parse_shift, source_location: start)
          elsif match_tok(TOK_GT)
            left = BinaryExpr.new(op: ">", left: left, right: parse_shift, source_location: start)
          elsif match_tok(TOK_GTEQ)
            left = BinaryExpr.new(op: ">=", left: left, right: parse_shift, source_location: start)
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
            left = BinaryExpr.new(op: "<<", left: left, right: parse_additive, source_location: start)
          elsif match_tok(TOK_RSHIFT)
            left = BinaryExpr.new(op: ">>", left: left, right: parse_additive, source_location: start)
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
            left = BinaryExpr.new(op: "+", left: left, right: parse_multiplicative, source_location: start)
          elsif match_tok(TOK_MINUS)
            left = BinaryExpr.new(op: "-", left: left, right: parse_multiplicative, source_location: start)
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
            left = BinaryExpr.new(op: "*", left: left, right: parse_unary, source_location: start)
          elsif match_tok(TOK_SLASH)
            left = BinaryExpr.new(op: "/", left: left, right: parse_unary, source_location: start)
          elsif match_tok(TOK_PERCENT)
            left = BinaryExpr.new(op: "%", left: left, right: parse_unary, source_location: start)
          else
            break
          end
        end
        left
      end

      def parse_unary
        start = loc
        expr = parse_unary_operand
        @go_starts[expr] = start
        expr
      end

      def parse_unary_operand
        op_loc = loc
        if match_tok(TOK_BANG)
          return UnaryExpr.new(op: "!", operand: nested { parse_unary }, source_location: op_loc)
        end
        if match_tok(TOK_MINUS)
          return UnaryExpr.new(op: "-", operand: nested { parse_unary }, source_location: op_loc)
        end
        # Go uses ^ as bitwise NOT (complement) when used as unary prefix
        if match_tok(TOK_CARET)
          return UnaryExpr.new(op: "~", operand: nested { parse_unary }, source_location: op_loc)
        end

        expr = parse_postfix_chain(parse_primary)
        @go_atoms[expr] = true # N-056: an operand is an atom
        expr
      end

      # F-0749: one call-argument list, from `(` through `)`, for every call
      # form (ordinary calls, type conversions and the BigintBig helpers).
      # Arguments are separated by one `,`; a single trailing `,` is Go; a `)`
      # on a later line than the last argument needs that trailing `,`,
      # because Go inserts a `;` at the line break.
      def parse_go_call_args
        expect(TOK_LPAREN)
        args = []
        while !check(TOK_RPAREN) && !check(TOK_EOF)
          args << parse_expression
          next if match_tok(TOK_COMMA)
          if check(TOK_RPAREN) && peek.line != @tokens[@pos - 1].line
            t = peek
            @errors << Diagnostic.new(
              message: "missing ',' before newline in argument list",
              severity: Severity::ERROR,
              loc: SourceLocation.new(file: @file_name, line: t.line, column: t.col)
            )
          end
          next if check(TOK_RPAREN) || check(TOK_EOF)

          # Arguments need a `,` between them, as in Go. `f(x x)` used to
          # parse as a two-argument call.
          t = peek
          @errors << Diagnostic.new(
            message: "missing ',' in argument list",
            severity: Severity::ERROR,
            loc: SourceLocation.new(file: @file_name, line: t.line, column: t.col)
          )
          break
        end
        expect(TOK_RPAREN)
        args
      end

      def parse_postfix_chain(expr)
        loop do
          if check(TOK_LPAREN)
            # Function call
            args = parse_go_call_args
            expr = CallExpr.new(callee: expr, args: args)
          elsif match_tok(TOK_DOT)
            raw_prop = peek.value
            advance
            prop = Frontend.go_to_camel(raw_prop)
            # self.property -> PropertyAccessExpr
            if expr.is_a?(Identifier) && @self_names.include?(expr.name)
              expr = PropertyAccessExpr.new(property: prop)
            else
              expr = MemberExpr.new(object: expr, property: prop)
            end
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

      # Nested composite literal body: `{elem, elem, ...}` or `{ {..}, {..} }`.
      def parse_go_brace_literal
        expect(TOK_LBRACE)
        elements = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          elements << if check(TOK_LBRACE)
            nested { parse_go_brace_literal }
          else
            parse_expression
          end
          match_tok(TOK_COMMA)
        end
        expect(TOK_RBRACE)
        ArrayLiteralExpr.new(elements: elements)
      end

      def parse_primary
        tok = peek

        # Number literal
        if tok.kind == TOK_NUMBER
          advance
          val = begin
            Integer(tok.value, 10)
          rescue ArgumentError
            0
          end
          return BigIntLiteral.new(value: val)
        end

        # Hex string literal
        if tok.kind == TOK_HEXSTRING
          advance
          return ByteStringLiteral.new(value: tok.value, source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
        end

        # String literal -- used for hex-encoded ByteString values in Go contracts.
        # N-439: the literal is first decoded with Go's string rules (the
        # tokenizer has already refused an invalid escape), then the decoded
        # text goes through the hex check; a raw (backtick) literal is its
        # text verbatim, carriage returns discarded.
        # N-448: a bare non-empty literal is refused (natively ASCII text, to the
        # compiler hex). Exempt: "" and a runar.Asm body.
        if tok.kind == TOK_STRING || tok.kind == TOK_BACKTICK
          idx = @pos
          advance
          value = if tok.kind == TOK_STRING
                    Frontend.go_decode_string_escapes(tok.value).force_encoding("UTF-8").scrub
                  else
                    tok.value.delete("\r")
                  end
          if !value.empty? && !@bare_literal_ok.include?(idx)
            @errors << Frontend.lex_error(Frontend.go_bare_string_literal_message(value), @file_name, tok.line, tok.col)
          end
          return ByteStringLiteral.new(value: value, source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
        end

        # Boolean literals
        if tok.kind == TOK_IDENT && tok.value == "true"
          advance
          return BoolLiteral.new(value: true)
        end
        if tok.kind == TOK_IDENT && tok.value == "false"
          advance
          return BoolLiteral.new(value: false)
        end

        # Parenthesized expression
        if tok.kind == TOK_LPAREN
          advance
          expr = parse_expression
          expect(TOK_RPAREN)
          return expr
        end

        # Go composite literal for arrays: [N]Type{elements} or
        # [N][M]Type{{...},{...}}. Also accept the plain bracket-list form
        # `[a, b, c]` for compatibility. Both lower to an ArrayLiteralExpr so
        # downstream passes (typecheck, ANF-lowering for +checkMultiSig+) see
        # the same array_literal node shape used by every other format parser.
        if tok.kind == TOK_LBRACKET
          saved = @pos
          advance # skip '['
          # Look ahead to decide between Go composite literal (`[N]...{...}`)
          # and the legacy bracket-list form (`[a, b, c]`).
          if check(TOK_NUMBER) && peek_next.kind == TOK_RBRACKET
            # The declared lengths, outermost first.
            dims = [Integer(advance.value, 10)]
            advance # ']'
            # Consume any additional leading `[M]` dimensions.
            while check(TOK_LBRACKET) && peek_next.kind == TOK_NUMBER &&
                  @pos + 2 < @tokens.length && @tokens[@pos + 2].kind == TOK_RBRACKET
              advance # '['
              dims << Integer(advance.value, 10)
              advance # ']'
            end
            # Consume the element type: `runar.Sig`, `bool`, etc.
            elem_start = @pos
            if check_ident("runar") && peek_next.kind == TOK_DOT
              advance # runar
              advance # .
              advance if check(TOK_IDENT) # type name
            elsif check(TOK_IDENT)
              advance # type name
            end
            # Now expect `{` -- composite literal body.
            if check(TOK_LBRACE)
              spelled = @tokens[elem_start...@pos].map(&:value).join
              lit = parse_go_brace_literal
              problem = Frontend.go_array_literal_problem(lit, dims, spelled)
              if problem
                @errors << Diagnostic.new(
                  message: problem, severity: Severity::ERROR,
                  loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)
                )
              end
              return lit
            end
            # Not a composite literal after all -- roll back.
            @pos = saved
            advance # re-skip '['
          end
          elements = []
          while !check(TOK_RBRACKET) && !check(TOK_EOF)
            elements << parse_expression
            match_tok(TOK_COMMA)
          end
          expect(TOK_RBRACKET)
          return ArrayLiteralExpr.new(elements: elements)
        end

        # Nested composite literal body: `{elem, elem, ...}`.
        if tok.kind == TOK_LBRACE
          return parse_go_brace_literal
        end

        # Identifier -- handles runar.X, receiver.Field, plain idents
        if tok.kind == TOK_IDENT
          advance

          # Check for runar.X(args) -- builtin call or type cast
          if tok.value == "runar" && check(TOK_DOT)
            advance # skip '.'
            member_name = expect(TOK_IDENT).value
            @runar_refs << [member_name, SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)]

            # Special-case runar.ByteString("literal") -> ByteStringLiteral
            # with hex-encoded raw bytes. Any other arg form (e.g. a variable)
            # falls through to the generic type-cast unwrap below.
            if member_name == "ByteString" && check(TOK_LPAREN) && [TOK_STRING, TOK_BACKTICK].include?(@tokens[@pos + 1]&.kind) && @tokens[@pos + 2]&.kind == TOK_RPAREN
              advance # consume '('
              str_tok = advance # consume string
              advance # consume ')'
              # N-437: a raw (backtick) string is its text verbatim as UTF-8,
              # carriage returns discarded (Go spec).
              str_bytes = if str_tok.kind == TOK_BACKTICK
                            str_tok.value.delete("\r").b
                          else
                            Frontend.go_decode_string_escapes(str_tok.value)
                          end
              hex_str = str_bytes.bytes.map { |b| format("%02x", b) }.join
              return ByteStringLiteral.new(value: hex_str)
            end

            # N-448: runar.HexToBytes("deadbeef") is the explicit hex spelling.
            if member_name == "HexToBytes" && check(TOK_LPAREN)
              arg_tok = @tokens[@pos + 1]
              if [TOK_STRING, TOK_BACKTICK].include?(arg_tok&.kind) && @tokens[@pos + 2]&.kind == TOK_RPAREN
                advance # '('
                advance # literal
                advance # ')'
                value = if arg_tok.kind == TOK_STRING
                          Frontend.go_decode_string_escapes(arg_tok.value).force_encoding("UTF-8").scrub
                        else
                          arg_tok.value.delete("\r")
                        end
                return ByteStringLiteral.new(value: value, source_location: SourceLocation.new(file: @file_name, line: arg_tok.line, column: arg_tok.col))
              end
              @errors << Frontend.lex_error("runar.HexToBytes expects a single string literal argument", @file_name, tok.line, tok.col)
            end

            # N-448: the first argument of runar.Asm(...) is an opcode body.
            if member_name == "Asm" && check(TOK_LPAREN) && [TOK_STRING, TOK_BACKTICK].include?(@tokens[@pos + 1]&.kind)
              @bare_literal_ok << (@pos + 1)
            end

            # Check for type cast: runar.Bigint(expr), runar.Bool(expr), etc.
            if GO_CAST_TYPES.include?(member_name) && check(TOK_LPAREN)
              # F-0749: the shared argument loop, then the count, as the other
              # tiers do. A hand-written `(` expr `)` here skipped the newline
              # rule and refused a valid trailing comma.
              args = parse_go_call_args
              unless args.length == 1
                @errors << Diagnostic.new(
                  message: "runar.#{member_name}() expects exactly 1 argument, got #{args.length}",
                  severity: Severity::ERROR,
                  loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)
                )
                return BigIntLiteral.new(value: 0)
              end
              return args[0] # unwrap type cast
            end

            # BigintBig operator helper: runar.BigintBigEqual(a, b) is `a === b`.
            big_op = GO_BIGINTBIG_OPS[member_name]
            if big_op && check(TOK_LPAREN)
              # F-0749: the shared argument loop, then the count.
              args = parse_go_call_args
              unless args.length == 2
                @errors << Diagnostic.new(
                  message: "runar.#{member_name}() expects exactly 2 arguments, got #{args.length}",
                  severity: Severity::ERROR,
                  loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)
                )
                return BigIntLiteral.new(value: 0)
              end
              return BinaryExpr.new(op: big_op, left: args[0], right: args[1])
            end

            # Map to builtin name
            builtin_name = Frontend.go_map_builtin(member_name)
            return Identifier.new(name: builtin_name)
          end

          # Receiver name -- will be resolved in postfix chain
          if @self_names.include?(tok.value)
            return Identifier.new(name: tok.value)
          end

          # Non-receiver identifiers get camelCase conversion
          return Identifier.new(name: Frontend.go_to_camel(tok.value), source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
        end

        # F-0724: nothing in this surface can start an expression with this
        # token. It used to become an Identifier named after it (`b := )`
        # failed later as "Undefined variable ')'", and .runar.zig `_ = ;`
        # compiled). Reported as the TS reference does.
        @errors << Frontend.lex_error("Unexpected token in expression: '#{tok.value.to_s.empty? ? tok.kind : tok.value}'",
                                      @file_name, tok.line, tok.col)
        advance
        BigIntLiteral.new(value: 0)
      end
    end

    # -------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------

    # Parse a Go-format Runar contract (.runar.go).
    #
    # @param source [String] the source code
    # @param file_name [String] the file name (used in diagnostics)
    # @return [ParseResult]
    def self.parse_go(source, file_name)
      # F-011: run the parser below and keep its tokenizer's diagnostics.
      # DoS-bound size guard, enforced at every exported parser entry, not
      # just _parse_source. N-136.
      RunarCompiler::Frontend::InputLimits.assert_source_bytes_under_limit(source)
      # X-0007 / X-0008: the dispatcher's lone-CR and separator refusal, here too.
      lone_cr = RunarCompiler::Frontend::InputLimits.lone_cr_guard_result(source)
      return lone_cr unless lone_cr.nil?

      lex = []
      Frontend.with_lex_errors(
        InputLimits.with_nesting_limit(file_name) { _parse_go_tokens(source, file_name, lex) }, lex
      )
    end

    def self._parse_go_tokens(source, file_name, lex)
      p = GoParser.new(file_name)
      directives = []
      p.tokens = tokenize_go(source, lex, file_name, directives)
      p.directives = directives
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
