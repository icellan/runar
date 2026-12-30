# frozen_string_literal: true

# Ruby format parser (.runar.rb) for the Runar compiler.
#
# Ported from compilers/python/runar_compiler/frontend/parser_ruby.py.
# Hand-written tokenizer + recursive descent parser.
#
# Ruby syntax conventions used in Runar contracts:
#   - +class Foo < Runar::SmartContract+ /
#     +class Foo < Runar::StatefulSmartContract+
#   - +runar_public+ marker for public methods (with optional param types)
#   - +@instance_var+ for property access (maps to +this.prop+)
#   - +prop :name, Type [, readonly: true]+ for typed property declarations
#   - +assert expr+ for assertions (keyword, no parentheses required)
#   - snake_case names converted to camelCase in AST
#   - +and+/+or+/+not+ for boolean operators alongside +&&+/+||+/+!+
#   - +end+ keyword terminates blocks (no significant whitespace)
#   - +unless+ maps to if with negated condition
#   - +for i in 0...n+ / +for i in 0..n+ for bounded loops

require "set"
require_relative "ast_nodes"
require_relative "tail_return"
require_relative "diagnostic"
require_relative "parse_result"
require_relative "identifier_collision"
require_relative "input_limits"
require_relative "sighash_directive"

module RunarCompiler
  module Frontend
    # -----------------------------------------------------------------------
    # Token types (namespaced to avoid collision with other parsers)
    # -----------------------------------------------------------------------

    module RubyTokens
      TOK_EOF        = 0
      TOK_IDENT      = 1
      TOK_NUMBER     = 2
      TOK_HEXSTRING  = 3   # single-quoted string -> hex ByteString
      TOK_STRING     = 4   # double-quoted string
      TOK_SYMBOL     = 5   # :name
      TOK_IVAR       = 6   # @name
      TOK_LPAREN     = 7   # (
      TOK_RPAREN     = 8   # )
      TOK_LBRACKET   = 9   # [
      TOK_RBRACKET   = 10  # ]
      TOK_COMMA      = 11  # ,
      TOK_DOT        = 12  # .
      TOK_COLON      = 13  # :
      TOK_COLONCOLON = 14  # ::
      TOK_ASSIGN     = 15  # =
      TOK_EQEQ       = 16  # ==
      TOK_NOTEQ      = 17  # !=
      TOK_LT         = 18  # <
      TOK_LTEQ       = 19  # <=
      TOK_GT         = 20  # >
      TOK_GTEQ       = 21  # >=
      TOK_PLUS       = 22  # +
      TOK_MINUS      = 23  # -
      TOK_STAR       = 24  # *
      TOK_SLASH      = 25  # /
      TOK_PERCENT    = 26  # %
      TOK_STARSTAR   = 27  # **
      TOK_BANG       = 28  # !
      TOK_TILDE      = 29  # ~
      TOK_AMP        = 30  # &
      TOK_PIPE       = 31  # |
      TOK_CARET      = 32  # ^
      TOK_AMPAMP     = 33  # &&
      TOK_PIPEPIPE   = 34  # ||
      TOK_LSHIFT     = 35  # <<
      TOK_RSHIFT     = 36  # >>
      TOK_PLUSEQ     = 37  # +=
      TOK_MINUSEQ    = 38  # -=
      TOK_STAREQ     = 39  # *=
      TOK_SLASHEQ    = 40  # /=
      TOK_PERCENTEQ  = 41  # %=
      TOK_DOTDOT     = 42  # ..
      TOK_DOTDOTDOT  = 43  # ...
      TOK_QUESTION   = 44  # ?
      TOK_NEWLINE    = 45

      # Keywords
      TOK_CLASS   = 50
      TOK_DEF     = 51
      TOK_IF      = 52
      TOK_ELSIF   = 53
      TOK_ELSE    = 54
      TOK_UNLESS  = 55
      TOK_FOR     = 56
      TOK_IN      = 57
      TOK_END     = 58
      TOK_RETURN  = 59
      TOK_TRUE    = 60
      TOK_FALSE   = 61
      TOK_NIL     = 62
      TOK_AND     = 63
      TOK_OR      = 64
      TOK_NOT     = 65
      TOK_SUPER   = 66
      TOK_REQUIRE = 67
      TOK_ASSERT  = 68
      TOK_DO      = 69

      # N-053: the tokens that can begin an expression and are not already a
      # statement form of their own (mirrors the TS reference's
      # RB_EXPRESSION_START).
      RB_EXPR_START_KINDS = [
        TOK_NUMBER, TOK_STRING, TOK_HEXSTRING, TOK_TRUE, TOK_FALSE, TOK_NIL,
        TOK_LPAREN, TOK_LBRACKET, TOK_MINUS, TOK_TILDE, TOK_BANG, TOK_NOT
      ].freeze

      KEYWORDS = {
        "class"   => TOK_CLASS,
        "def"     => TOK_DEF,
        "if"      => TOK_IF,
        "elsif"   => TOK_ELSIF,
        "else"    => TOK_ELSE,
        "unless"  => TOK_UNLESS,
        "for"     => TOK_FOR,
        "in"      => TOK_IN,
        "end"     => TOK_END,
        "return"  => TOK_RETURN,
        "true"    => TOK_TRUE,
        "false"   => TOK_FALSE,
        "nil"     => TOK_NIL,
        "and"     => TOK_AND,
        "or"      => TOK_OR,
        "not"     => TOK_NOT,
        "super"   => TOK_SUPER,
        "require" => TOK_REQUIRE,
        "assert"  => TOK_ASSERT,
        "do"      => TOK_DO,
      }.freeze

      # A single token produced by the tokenizer.
      Token = Struct.new(:kind, :value, :line, :col, keyword_init: true)
    end # module RubyTokens (token constants, keywords, Token struct)

    # -----------------------------------------------------------------------
    # Special name mappings (snake_case -> camelCase)
    # -----------------------------------------------------------------------

    SPECIAL_NAMES = {
      "initialize"                 => "constructor",
      "check_sig"                  => "checkSig",
      "check_multi_sig"            => "checkMultiSig",
      "check_preimage"             => "checkPreimage",
      "verify_wots"                => "verifyWOTS",
      "verify_wots_plus"           => "verifyWOTSPlus",
      "verify_slh_dsa_sha2_128s"   => "verifySLHDSA_SHA2_128s",
      "verify_slh_dsa_sha2_128f"   => "verifySLHDSA_SHA2_128f",
      "verify_slh_dsa_sha2_192s"   => "verifySLHDSA_SHA2_192s",
      "verify_slh_dsa_sha2_192f"   => "verifySLHDSA_SHA2_192f",
      "verify_slh_dsa_sha2_256s"   => "verifySLHDSA_SHA2_256s",
      "verify_slh_dsa_sha2_256f"   => "verifySLHDSA_SHA2_256f",
      "verify_rabin_sig"           => "verifyRabinSig",
      "ec_add"                     => "ecAdd",
      "ec_mul"                     => "ecMul",
      "ec_mul_gen"                 => "ecMulGen",
      "ec_negate"                  => "ecNegate",
      "ec_on_curve"                => "ecOnCurve",
      "ec_mod_reduce"              => "ecModReduce",
      "ec_encode_compressed"       => "ecEncodeCompressed",
      "ec_make_point"              => "ecMakePoint",
      "ec_point_x"                 => "ecPointX",
      "ec_point_y"                 => "ecPointY",
      # P-256
      "p256_add"                   => "p256Add",
      "p256_mul"                   => "p256Mul",
      "p256_mul_gen"               => "p256MulGen",
      "p256_negate"                => "p256Negate",
      "p256_on_curve"              => "p256OnCurve",
      "p256_encode_compressed"     => "p256EncodeCompressed",
      "verify_ecdsa_p256"          => "verifyECDSA_P256",
      # P-384
      "p384_add"                   => "p384Add",
      "p384_mul"                   => "p384Mul",
      "p384_mul_gen"               => "p384MulGen",
      "p384_negate"                => "p384Negate",
      "p384_on_curve"              => "p384OnCurve",
      "p384_encode_compressed"     => "p384EncodeCompressed",
      "verify_ecdsa_p384"          => "verifyECDSA_P384",
      "add_output"                 => "addOutput",
      "add_raw_output"             => "addRawOutput",
      "add_data_output"            => "addDataOutput",
      "get_state_script"           => "getStateScript",
      "extract_locktime"           => "extractLocktime",
      "extract_output_hash"        => "extractOutputHash",
      "extract_amount"             => "extractAmount",
      "extract_version"            => "extractVersion",
      "extract_sequence"           => "extractSequence",
      "extract_nsequence"          => "extractNSequence",
      "extract_hash_prevouts"      => "extractHashPrevouts",
      "extract_hash_sequence"      => "extractHashSequence",
      "extract_outpoint"           => "extractOutpoint",
      "extract_script_code"        => "extractScriptCode",
      "extract_input_index"        => "extractInputIndex",
      "extract_sig_hash_type"      => "extractSigHashType",
      "extract_outputs"            => "extractOutputs",
      # Intent sub-covenant intrinsics (BSVM Phase 13)
      "extract_prev_output_script" => "extractPrevOutputScript",
      "require_output_p2pkh"       => "requireOutputP2PKH",
      "current_block_height"       => "currentBlockHeight",
      "continuation_amount"        => "continuationAmount",
      "mul_div"                    => "mulDiv",
      "percent_of"                 => "percentOf",
      "reverse_bytes"              => "reverseBytes",
      "safe_div"                   => "safediv",
      "safe_mod"                   => "safemod",
      "div_mod"                    => "divmod",
      # SHA-256 partial verification
      "sha256_compress"            => "sha256Compress",
      "sha256_finalize"            => "sha256Finalize",
      "sha256"                     => "sha256",
      "ripemd160"                  => "ripemd160",
      "hash160"                    => "hash160",
      "hash256"                    => "hash256",
      "num2bin"                    => "num2bin",
      "bin2num"                    => "bin2num",
      "log2"                       => "log2",
      # EC constants -- pass through unchanged
      "EC_P"                       => "EC_P",
      "EC_N"                       => "EC_N",
      "EC_G"                       => "EC_G",
    }.freeze

    # Names that pass through unchanged (no snake_case conversion)
    PASSTHROUGH_NAMES = Set.new(%w[
      bool abs min max len pow cat within
      safediv safemod clamp sign sqrt gcd divmod
      log2 substr
    ]).freeze

    # -----------------------------------------------------------------------
    # snake_case -> camelCase conversion
    # -----------------------------------------------------------------------

    # Convert a snake_case identifier to camelCase.
    #
    # Split on +_+ and capitalize the first character of every following part,
    # skipping empty parts. This is the shared R-113 rule — the same algorithm
    # as +snakeToCamelCore+ (TS), +rbConvertName+ (Go), +snake_to_camel+
    # (Rust) and +snakeToCamel+ (Zig).
    #
    # It used to be +gsub(/_([a-z0-9])/)+, which uppercases only a lower-case
    # letter or digit after the underscore and leaves +_+ before a CAPITAL in
    # place: a property +total_A+ reached the artifact as +total_A+ here and
    # as +totalA+ in ts/go/rust/zig. The script hex is identical either way,
    # so hex parity never saw it — but +serializeState+ looks state up by
    # +field.name+, so the two spellings do not interoperate.
    #
    # Leading underscores are stripped so that +_require_owner+ becomes
    # +requireOwner+ (not +RequireOwner+). An all-underscore name has nothing
    # left to convert and is returned unchanged, as in the Go tier.
    def self.snake_to_camel(name)
      stripped = name.sub(/\A_+/, "")
      return name if stripped.empty?

      parts = stripped.split("_", -1)
      return stripped if parts.length <= 1

      parts[0] + parts[1..].reject(&:empty?).map { |part| part[0].upcase + part[1..] }.join
    end

    # Map a Ruby snake_case name to its Runar AST callee name.
    def self.map_builtin_name(name)
      return SPECIAL_NAMES[name] if SPECIAL_NAMES.key?(name)
      return name if PASSTHROUGH_NAMES.include?(name)

      snake_to_camel(name)
    end

    # -----------------------------------------------------------------------
    # Type mapping
    # -----------------------------------------------------------------------

    RB_TYPE_MAP = {
      "Bigint"          => "bigint",
      "Integer"         => "bigint",
      "Int"             => "bigint",
      "Boolean"         => "boolean",
      "Bool"            => "boolean",
      "ByteString"      => "ByteString",
      "PubKey"          => "PubKey",
      "Sig"             => "Sig",
      "Addr"            => "Addr",
      "Sha256"          => "Sha256",
      "Sha256Digest"    => "Sha256",
      "Ripemd160"       => "Ripemd160",
      "SigHashPreimage" => "SigHashPreimage",
      "RabinSig"        => "RabinSig",
      "RabinPubKey"     => "RabinPubKey",
      "Point"           => "Point",
      "P256Point"       => "P256Point",
      "P384Point"       => "P384Point",
    }.freeze

    # Map a Ruby type name to a Runar TypeNode.
    def self.map_rb_type(name)
      mapped = RB_TYPE_MAP.fetch(name, name)
      if primitive_type?(mapped)
        PrimitiveType.new(name: mapped)
      else
        CustomType.new(name: mapped)
      end
    end

    # -----------------------------------------------------------------------
    # Single-character token map, helpers, and tokenizer (namespaced)
    # -----------------------------------------------------------------------

    module RubyTokens
      SINGLE_CHAR_TOKENS = {
        "," => TOK_COMMA,
        "." => TOK_DOT,
        ":" => TOK_COLON,
        "+" => TOK_PLUS,
        "-" => TOK_MINUS,
        "*" => TOK_STAR,
        "/" => TOK_SLASH,
        "%" => TOK_PERCENT,
        "!" => TOK_BANG,
        "~" => TOK_TILDE,
        "&" => TOK_AMP,
        "|" => TOK_PIPE,
        "^" => TOK_CARET,
        "?" => TOK_QUESTION,
        "<" => TOK_LT,
        ">" => TOK_GT,
        "=" => TOK_ASSIGN,
      }.freeze

      # Compound assignment operators -> binary op string
      COMPOUND_OPS = {
        TOK_PLUSEQ    => "+",
        TOK_MINUSEQ   => "-",
        TOK_STAREQ    => "*",
        TOK_SLASHEQ   => "/",
        TOK_PERCENTEQ => "%",
      }.freeze

      def self.ident_start?(ch)
        ch.match?(/[A-Za-z_]/)
      end

      def self.ident_part?(ch)
        ch.match?(/[A-Za-z0-9_]/)
      end

      # Tokenize a Ruby Runar source file line by line.
      #
      # The tokenizer processes one line at a time, tracking parenthesis depth
      # to suppress NEWLINE tokens inside multi-line expressions. This matches
      # the behavior of the TypeScript reference implementation.
      #
      # +errors+, when given, receives tokenizer diagnostics (currently only an
      # unterminated +=begin+ embedded document).
      def self.tokenize(source, errors = nil, lex = [], file_name = "")
      tokens = []
      lines = source.split("\n", -1)
      paren_depth = 0
      # Line number of an open +=begin+ embedded document, or nil.
      block_comment_start = nil

      lines.each_with_index do |raw_line, line_idx|
        line_num = line_idx + 1

        # Strip trailing carriage return
        line = raw_line.chomp("\r")

        # F-018: Ruby embedded documents. +=begin+ / +=end+ open and close a
        # block comment only at column 0 and only as a whole word (followed by
        # whitespace or end of line) -- exactly Ruby's own rule. Everything
        # from the +=begin+ line through the +=end+ line is a comment. Before
        # this, a method "commented out" this way compiled as a live spend path.
        if block_comment_start
          block_comment_start = nil if line.match?(/\A=end(?:\s|\z)/)
          next
        end
        if line.match?(/\A=begin(?:\s|\z)/)
          block_comment_start = line_num
          next
        end

        # Skip blank lines and comment-only lines
        stripped = line.lstrip
        next if stripped.empty? || stripped.start_with?("#")

        # Tokenize the content of this line
        pos = line.length - stripped.length # starting position (after indent)

        while pos < line.length
          ch = line[pos]
          # 0-based column, matching this tier's eight other format parsers
          # (parser_ts/go/sol/move/python/rust/zig/java all start each line at
          # col 0) and the source-map convention (1-based line, 0-based column
          # — see conformance/source-map/README.md). This parser was the lone
          # 1-based outlier, which made .runar.rb source maps anchor one
          # character past every token start.
          col = pos

          # Whitespace within a line
          if ch == " " || ch == "\t"
            pos += 1
            next
          end

          # Comment -- rest of line is ignored
          break if ch == "#"

          # Instance variable: @name -> single ivar token
          if ch == "@"
            pos += 1
            name_start = pos
            while pos < line.length && ident_part?(line[pos])
              pos += 1
            end
            name = line[name_start...pos]
            if name && !name.empty?
              tokens << Token.new(kind: TOK_IVAR, value: name, line: line_num, col: col)
            else
              # N-214: a bare `@` was dropped, so `a + @ b` compiled as
              # `a + b`. The TS reference lexes it as its own token and
              # refuses it in the expression; refuse it with TS's diagnostic.
              lex << Frontend.lex_error("Unexpected token in expression: '@'", file_name, line_num, col)
            end
            next
          end

          # Three-dot range operator (must be tried before two-dot)
          if ch == "." && pos + 2 < line.length && line[pos + 1] == "." && line[pos + 2] == "."
            tokens << Token.new(kind: TOK_DOTDOTDOT, value: "...", line: line_num, col: col)
            pos += 3
            next
          end

          # Two-dot range operator
          if ch == "." && pos + 1 < line.length && line[pos + 1] == "."
            tokens << Token.new(kind: TOK_DOTDOT, value: "..", line: line_num, col: col)
            pos += 2
            next
          end

          # Two-character operators (longest match first)
          if pos + 1 < line.length
            two = line[pos, 2]
            case two
            when "**"
              tokens << Token.new(kind: TOK_STARSTAR, value: "**", line: line_num, col: col)
              pos += 2
              next
            when "::"
              tokens << Token.new(kind: TOK_COLONCOLON, value: "::", line: line_num, col: col)
              pos += 2
              next
            when "=="
              tokens << Token.new(kind: TOK_EQEQ, value: "==", line: line_num, col: col)
              pos += 2
              next
            when "!="
              tokens << Token.new(kind: TOK_NOTEQ, value: "!=", line: line_num, col: col)
              pos += 2
              next
            when "<="
              tokens << Token.new(kind: TOK_LTEQ, value: "<=", line: line_num, col: col)
              pos += 2
              next
            when ">="
              tokens << Token.new(kind: TOK_GTEQ, value: ">=", line: line_num, col: col)
              pos += 2
              next
            when "<<"
              tokens << Token.new(kind: TOK_LSHIFT, value: "<<", line: line_num, col: col)
              pos += 2
              next
            when ">>"
              tokens << Token.new(kind: TOK_RSHIFT, value: ">>", line: line_num, col: col)
              pos += 2
              next
            when "&&"
              tokens << Token.new(kind: TOK_AMPAMP, value: "&&", line: line_num, col: col)
              pos += 2
              next
            when "||"
              tokens << Token.new(kind: TOK_PIPEPIPE, value: "||", line: line_num, col: col)
              pos += 2
              next
            when "+="
              tokens << Token.new(kind: TOK_PLUSEQ, value: "+=", line: line_num, col: col)
              pos += 2
              next
            when "-="
              tokens << Token.new(kind: TOK_MINUSEQ, value: "-=", line: line_num, col: col)
              pos += 2
              next
            when "*="
              tokens << Token.new(kind: TOK_STAREQ, value: "*=", line: line_num, col: col)
              pos += 2
              next
            when "/="
              tokens << Token.new(kind: TOK_SLASHEQ, value: "/=", line: line_num, col: col)
              pos += 2
              next
            when "%="
              tokens << Token.new(kind: TOK_PERCENTEQ, value: "%=", line: line_num, col: col)
              pos += 2
              next
            end
          end

          # Parentheses (track depth for multi-line suppression)
          if ch == "("
            paren_depth += 1
            tokens << Token.new(kind: TOK_LPAREN, value: "(", line: line_num, col: col)
            pos += 1
            next
          end
          if ch == ")"
            paren_depth = [0, paren_depth - 1].max
            tokens << Token.new(kind: TOK_RPAREN, value: ")", line: line_num, col: col)
            pos += 1
            next
          end
          if ch == "["
            paren_depth += 1
            tokens << Token.new(kind: TOK_LBRACKET, value: "[", line: line_num, col: col)
            pos += 1
            next
          end
          if ch == "]"
            paren_depth = [0, paren_depth - 1].max
            tokens << Token.new(kind: TOK_RBRACKET, value: "]", line: line_num, col: col)
            pos += 1
            next
          end

          # Symbol: :name (but not :: which was handled above)
          if ch == ":" && pos + 1 < line.length && ident_start?(line[pos + 1])
            pos += 1 # skip ':'
            name_start = pos
            while pos < line.length && ident_part?(line[pos])
              pos += 1
            end
            symbol_name = line[name_start...pos]
            tokens << Token.new(kind: TOK_SYMBOL, value: symbol_name, line: line_num, col: col)
            next
          end

          # Single-character operators and delimiters
          if SINGLE_CHAR_TOKENS.key?(ch)
            tokens << Token.new(kind: SINGLE_CHAR_TOKENS[ch], value: ch, line: line_num, col: col)
            pos += 1
            next
          end

          # Single-quoted string literal -> hex ByteString
          if ch == "'"
            pos += 1 # skip opening quote
            val_chars = +""
            while pos < line.length && line[pos] != "'"
              if line[pos] == "\\" && pos + 1 < line.length
                val_chars << line[pos] # F-0426: an escape keeps its backslash (never read as a hex digit)
                pos += 1
                val_chars << line[pos]
                pos += 1
              else
                val_chars << line[pos]
                pos += 1
              end
            end
            if pos < line.length
              pos += 1 # skip closing quote
            else
              # F-011: line-based, so reaching the line break means the
              # literal is unterminated; refuse it, never end it silently.
              lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, line_num, col)
            end
            tokens << Token.new(kind: TOK_HEXSTRING, value: val_chars, line: line_num, col: col)
            next
          end

          # Double-quoted string literal
          if ch == '"'
            pos += 1 # skip opening quote
            val_chars = +""
            while pos < line.length && line[pos] != '"'
              if line[pos] == "\\" && pos + 1 < line.length
                val_chars << line[pos] # F-0426: an escape keeps its backslash (never read as a hex digit)
                pos += 1
                val_chars << line[pos]
                pos += 1
              else
                val_chars << line[pos]
                pos += 1
              end
            end
            if pos < line.length
              pos += 1 # skip closing quote
            else
              # F-011: line-based, so reaching the line break means the
              # literal is unterminated; refuse it, never end it silently.
              lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, line_num, col)
            end
            tokens << Token.new(kind: TOK_STRING, value: val_chars, line: line_num, col: col)
            next
          end

          # Numbers (F-026): the whole glued [0-9A-Za-z_] run is one literal.
          if ch.match?(/[0-9]/)
            pos, num_chars, = IntLiteral.lex_number("rb", line, pos, lex, file_name, line_num, col)
            tokens << Token.new(kind: TOK_NUMBER, value: num_chars, line: line_num, col: col)
            next
          end

          # Identifiers and keywords
          if ident_start?(ch)
            name_start = pos
            while pos < line.length && ident_part?(line[pos])
              pos += 1
            end
            # Ruby trailing ? or ! (e.g. empty?, include!). F-0133: a `!`
            # followed by `=` is the `!=` operator, not part of the name
            # (`x!=y` is `x != y` in Ruby).
            if pos < line.length && (line[pos] == "?" || (line[pos] == "!" && line[pos + 1] != "="))
              pos += 1
            end
            word = line[name_start...pos]
            kw = KEYWORDS[word]
            if kw
              tokens << Token.new(kind: kw, value: word, line: line_num, col: col)
            else
              tokens << Token.new(kind: TOK_IDENT, value: word, line: line_num, col: col)
            end
            next
          end

          # N-214: an unrecognised character is refused, as the TS reference
          # does, rather than skipped: skipping compiled `a + § b` as `a + b`.
          lex << Frontend.lex_error("Unexpected character '#{ch}'", file_name, line_num, col)
          pos += 1
        end

        # Emit NEWLINE at end of significant line (only if not inside parens)
        if paren_depth == 0
          tokens << Token.new(kind: TOK_NEWLINE, value: "", line: line_num, col: line.length + 1)
        end
      end

      if block_comment_start && errors
        errors << "unterminated '=begin' block comment starting at line #{block_comment_start}: missing '=end'"
      end

      tokens << Token.new(kind: TOK_EOF, value: "", line: lines.length + 1, col: 1)
      tokens
    end
    end # module RubyTokens (token maps, helpers, tokenizer)

    # -----------------------------------------------------------------------
    # Bare method call rewriting
    # -----------------------------------------------------------------------

    # Rewrite bare function calls to declared contract methods as this.method().
    #
    # In Ruby, +compute_threshold(a, b)+ inside a contract method is equivalent
    # to +self.compute_threshold(a, b)+, which should produce the same AST node
    # as +this.computeThreshold(a, b)+ in TypeScript.
    def self.rewrite_bare_method_calls(stmts, method_names)
      rewrite_expr = nil # forward declaration for closures

      rewrite_expr = lambda do |expr|
        case expr
        when CallExpr
          expr.args = expr.args.map { |a| rewrite_expr.call(a) }
          if expr.callee.is_a?(Identifier) && method_names.include?(expr.callee.name)
            expr.callee = PropertyAccessExpr.new(property: expr.callee.name)
          else
            expr.callee = rewrite_expr.call(expr.callee)
          end
          expr
        when BinaryExpr
          expr.left = rewrite_expr.call(expr.left)
          expr.right = rewrite_expr.call(expr.right)
          expr
        when UnaryExpr
          expr.operand = rewrite_expr.call(expr.operand)
          expr
        when TernaryExpr
          expr.condition = rewrite_expr.call(expr.condition)
          expr.consequent = rewrite_expr.call(expr.consequent)
          expr.alternate = rewrite_expr.call(expr.alternate)
          expr
        else
          expr
        end
      end

      rewrite_stmt = lambda do |stmt|
        case stmt
        when ExpressionStmt
          stmt.expr = rewrite_expr.call(stmt.expr)
        when VariableDeclStmt
          stmt.init = rewrite_expr.call(stmt.init)
        when AssignmentStmt
          stmt.value = rewrite_expr.call(stmt.value)
        when ReturnStmt
          stmt.value = rewrite_expr.call(stmt.value) if stmt.value
        when IfStmt
          stmt.condition = rewrite_expr.call(stmt.condition)
          rewrite_bare_method_calls(stmt.then, method_names)
          rewrite_bare_method_calls(stmt.else_, method_names) if stmt.else_ && !stmt.else_.empty?
        when ForStmt
          rewrite_bare_method_calls(stmt.body, method_names)
        end
      end

      stmts.each { |stmt| rewrite_stmt.call(stmt) }
    end

    # -----------------------------------------------------------------------
    # Parser
    # -----------------------------------------------------------------------

    # Recursive descent parser for Ruby-format Runar contracts.
    class RbParser
      include InputLimits::NestingCounter

      include RubyTokens

      def initialize(tokens, file_name)
        @tokens = tokens
        @pos = 0
        @file = file_name
        @errors = []
        # Track locally declared variables per method scope
        @declared_locals = Set.new
        # F-0035: the current method's parameters (AST names), and the
        # statement-list nesting (1 is the method body itself).
        @method_params = Set.new
        # F-0428 (round 2): every `for` loop variable of the class (AST name,
        # source spelling, line, column), checked against the property names
        # once the whole class is parsed.
        @loop_vars = []
        @block_depth = 0
        # F-017: (source spelling, Rúnar name) of every declared identifier.
        @declared = []
        # X-0029: while a command-form assert argument is parsed, the index
        # of its first token (else nil), and the first keyword `or` / `and`
        # met at parenthesis/bracket depth 0 of it. Ruby binds those looser
        # than a command call (`assert x or y` is `(assert x) or y`), so they
        # never belong to the argument; the keyword is refused after it.
        @cmd_assert_arg_start = nil
        @cmd_assert_keyword = nil
        # Bracket depth of tokens [start, @cmd_assert_scanned): each token is
        # scanned once, so the check stays linear.
        @cmd_assert_scanned = 0
        @cmd_assert_depth = 0
        # X-0030: true while a statement-level expression is parsed (nested
        # parse_expression calls are part of it), and whether the next
        # statement-level expression is an assignment right-hand side.
        @kw_scan_active = false
        @kw_strict_next = false
      end

      # X-0029: record the keyword `or` / `and` at the current token when it
      # sits at depth 0 of a command-form assert argument.
      def note_cmd_assert_keyword
        return if @cmd_assert_arg_start.nil? || !@cmd_assert_keyword.nil?

        while @cmd_assert_scanned < @pos && @cmd_assert_scanned < @tokens.length
          case @tokens[@cmd_assert_scanned].kind
          when TOK_LPAREN, TOK_LBRACKET then @cmd_assert_depth += 1
          when TOK_RPAREN, TOK_RBRACKET then @cmd_assert_depth -= 1
          end
          @cmd_assert_scanned += 1
        end
        @cmd_assert_keyword = peek if @cmd_assert_depth.zero?
      end

      # -------------------------------------------------------------------
      # Token navigation
      # -------------------------------------------------------------------

      def current
        @pos < @tokens.length ? @tokens[@pos] : @tokens[-1] # EOF
      end

      def advance
        tok = current
        @pos += 1 if @pos < @tokens.length - 1
        tok
      end

      def peek
        current
      end

      def peek_ahead(offset = 1)
        idx = @pos + offset
        idx < @tokens.length ? @tokens[idx] : @tokens[-1]
      end

      def match_tok(kind)
        if current.kind == kind
          advance
          true
        else
          false
        end
      end

      def expect(kind, label = "")
        tok = current
        if tok.kind != kind
          desc = label.empty? ? kind.to_s : label
          @errors << "#{@file}:#{tok.line}:#{tok.col}: expected '#{desc}', got '#{tok.value.empty? ? tok.kind : tok.value}'"
        end
        advance
      end

      def check_ident(name)
        tok = current
        tok.kind == TOK_IDENT && tok.value == name
      end

      def loc
        tok = current
        SourceLocation.new(file: @file, line: tok.line, column: tok.col)
      end

      def skip_newlines
        advance while current.kind == TOK_NEWLINE
      end

      # -------------------------------------------------------------------
      # Top-level parsing
      # -------------------------------------------------------------------

      def parse
        skip_newlines

        # Consume +require 'runar'+ lines
        while peek.kind == TOK_REQUIRE
          parse_require_line
          skip_newlines
        end

        contract = parse_class
        unless contract.nil?
          # N-004: nothing may follow the class's +end+.
          skip_newlines
          trailing = peek
          unless trailing.kind == TOK_EOF
            @errors << "#{@file}:#{trailing.line}:#{trailing.col}: #{Frontend.unexpected_token_after_class_message(trailing.value)}"
          end
        end
        diagnostics = @errors.map { |e| Diagnostic.new(message: e, severity: Severity::ERROR) }
        if contract.nil?
          return ParseResult.new(errors: diagnostics)
        end

        diagnostics.concat(IdentifierCollision.diagnostics(@declared))
        ParseResult.new(contract: contract, errors: diagnostics)
      end

      private

      # Convert a DECLARED identifier and record it for the F-017 collision
      # rule (see identifier_collision.rb).
      def declare(raw)
        name = Frontend.snake_to_camel(raw)
        @declared << [raw, name]
        name
      end

      def parse_require_line
        advance # 'require'
        while peek.kind != TOK_NEWLINE && peek.kind != TOK_EOF
          advance
        end
        skip_newlines
      end

      def parse_class
        skip_newlines

        if peek.kind != TOK_CLASS
          @errors << "#{@file}:#{peek.line}: expected class declaration"
          return nil
        end
        advance # 'class'

        name_tok = expect(TOK_IDENT, "class name")
        contract_name = name_tok.value

        # Expect +< Runar::SmartContract+ or +< Runar::StatefulSmartContract+
        expect(TOK_LT, "<")

        first_part = advance # 'Runar' or the class name directly
        if peek.kind == TOK_COLONCOLON
          advance # '::'
          class_part = advance
          parent_class = class_part.value
        else
          parent_class = first_part.value
        end

        skip_newlines

        unless %w[SmartContract StatefulSmartContract UnsafeSmartContract].include?(parent_class)
          @errors << "#{@file}:#{first_part.line}: unknown parent class: '#{parent_class}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract"
          return nil
        end

        # Parse class body until +end+
        properties = []
        methods = []
        constructor = nil

        # Pending visibility/param types for the next method
        pending_visibility = nil
        pending_param_types = nil
        # N-093: pending +runar_sighash+ macros for the next +def+, each
        # {spec: String or nil (malformed), loc: SourceLocation}.
        pending_sighash = []
        # F-0429: the pending +runar_public+ / +params+ directive and where it
        # was written. Only a +def+ (or another directive) may follow it;
        # anything else refuses it.
        pending_directive = nil
        refuse_dangling_directive = lambda do
          if pending_directive
            @errors << located_message(pending_directive[:loc],
                                       Frontend.dangling_ruby_method_directive_message(pending_directive[:name]))
          end
          pending_directive = nil
          pending_visibility = nil
          pending_param_types = nil
        end

        while peek.kind != TOK_END && peek.kind != TOK_EOF
          skip_newlines
          break if peek.kind == TOK_END || peek.kind == TOK_EOF

          # +prop :name, Type [, readonly: true]+
          if check_ident("prop")
            refuse_dangling_directive.call
            prop = parse_prop(parent_class)
            properties << prop unless prop.nil?
            skip_newlines
            next
          end

          # N-093: +runar_sighash 'FLAGS'+ is the native spelling of the
          # +@sighash+ directive; it applies to the next +def+.
          if check_ident("runar_sighash")
            sighash_loc = loc
            advance # 'runar_sighash'
            arg = peek
            count = 0
            while peek.kind != TOK_NEWLINE && peek.kind != TOK_EOF
              advance
              count += 1
            end
            is_str = arg.kind == TOK_STRING || arg.kind == TOK_HEXSTRING
            pending_sighash << { spec: count == 1 && is_str ? arg.value : nil, loc: sighash_loc }
            skip_newlines
            next
          end

          # +runar_public [key: Type, ...]+
          if check_ident("runar_public")
            pending_directive ||= { name: "runar_public", loc: loc }
            advance # 'runar_public'
            pending_visibility = "public"
            pending_param_types = parse_optional_param_types
            skip_newlines
            next
          end

          # +params key: Type, ...+
          if check_ident("params")
            pending_directive ||= { name: "params", loc: loc }
            advance # 'params'
            pending_param_types = parse_optional_param_types
            skip_newlines
            next
          end

          # Method definition
          if peek.kind == TOK_DEF
            method = parse_method(pending_visibility, pending_param_types)
            if method.name == "constructor"
              # N-093: the constructor is not a spending entry point.
              pending_sighash.each do |p|
                @errors << located_message(p[:loc], SighashDirective.lost_directive_message("@sighash"))
              end
              @errors << located_message(method.source_location, "duplicate constructor") if constructor
              constructor = method
            else
              sighash = SighashDirective.resolve_native_sighash(
                method.name, method.visibility == "public", pending_sighash.map { |p| p[:spec] }
              )
              if sighash && sighash[:error]
                @errors << located_message(method.source_location, sighash[:error])
              elsif sighash
                method.sighash_type = sighash[:value]
              end
              methods << method
            end
            pending_visibility = nil
            pending_param_types = nil
            pending_directive = nil
            pending_sighash = []
            skip_newlines
            next
          end

          # Ruby's bare visibility markers are no-ops here (visibility comes
          # from +runar_public+); examples/ruby uses them.
          if check_ident("private") || check_ident("public")
            refuse_dangling_directive.call
            advance
            next
          end

          # N-004: refuse anything else (an indented +=begin+ lexes as +=+).
          stray = advance
          @errors << "#{@file}:#{stray.line}:#{stray.col}: #{Frontend.unexpected_class_body_token_message(stray.value)}"
        end

        # F-0429: a +runar_public+ / +params+ with no +def+ after it.
        refuse_dangling_directive.call

        # N-093: a +runar_sighash+ with no +def+ after it annotates nothing.
        pending_sighash.each do |p|
          @errors << located_message(p[:loc], SighashDirective.lost_directive_message("@sighash"))
        end

        # N-319: the class +end+ is required; EOF here means it is missing.
        unless match_tok(TOK_END)
          eof_tok = peek
          @errors << "#{@file}:#{eof_tok.line}:#{eof_tok.col}: unterminated class: missing closing 'end'"
        end

        # F-0428 (round 2): a loop variable named like a property (a bare
        # name that is not a local reads the property on this surface).
        prop_names = properties.map(&:name)
        @loop_vars.each do |name, raw, line, col|
          @errors << "#{@file}:#{line}:#{col}: #{Frontend.loop_variable_rebind_message(raw)}" if prop_names.include?(name)
        end

        # Auto-generate constructor if not provided
        constructor = auto_generate_constructor(properties) if constructor.nil?

        # Back-fill constructor param types from prop declarations.
        # Ruby +def initialize(pub_key_hash)+ has no type annotations --
        # we infer them from the matching +prop :pub_key_hash, Addr+.
        prop_type_map = {}
        properties.each { |p| prop_type_map[p.name] = p.type }
        constructor.params.each do |param|
          if param.type.is_a?(CustomType) && param.type.name == "unknown"
            prop_type = prop_type_map[param.name]
            param.type = prop_type unless prop_type.nil?
          end
        end

        # Rewrite bare calls to declared methods and intrinsics as this.method().
        # In Ruby, bare calls like +add_output(...)+ are equivalent to
        # +self.add_output(...)+ / +this.addOutput(...)+.
        intrinsic_methods = Set.new(%w[addOutput addRawOutput addDataOutput getStateScript])
        method_names = methods.map(&:name).to_set | intrinsic_methods
        # F-213 measure (B) before the recursive rewrite below walks the AST.
        InputLimits.assert_ast_nesting!(
          ContractNode.new(properties: properties, constructor: constructor, methods: methods)
        )
        methods.each do |m|
          Frontend.rewrite_bare_method_calls(m.body, method_names)
        end

        # Implicit return conversion for private methods.
        #
        # Ruby methods implicitly return the value of their last expression.
        # Private helper methods that return computed values (e.g. a fee
        # calculation) rely on this -- without conversion, the calling method
        # would receive no return value and the type checker would reject
        # the call. We detect ExpressionStmt as the final statement and
        # promote it to a ReturnStmt so the AST has an explicit return node
        # for ANF lowering and type checking to consume.
        methods.each do |m|
          # N-511: through the arms of a trailing if/else too, but only in a
          # helper that already returns a value explicitly somewhere, so a
          # void helper ending in an if/else of asserts is left as it was.
          TailReturn.promote(m.body, TailReturn.value_return?(m.body)) if m.visibility == "private"
        end

        ContractNode.new(
          name: contract_name,
          parent_class: parent_class,
          properties: properties,
          constructor: constructor,
          methods: methods,
          source_file: @file
        )
      end

      def parse_optional_param_types
        # Parse optional +key: Type+ pairs after +runar_public+ or +params+.
        # Returns nil if there are no pairs on this line.
        if peek.kind == TOK_NEWLINE || peek.kind == TOK_EOF || peek.kind == TOK_DEF
          return nil
        end

        param_types = {}

        while peek.kind != TOK_NEWLINE && peek.kind != TOK_EOF
          name_tok = advance
          raw_name = name_tok.value

          expect(TOK_COLON, ":")
          type_node = parse_type
          param_types[raw_name] = type_node

          break unless match_tok(TOK_COMMA)
        end

        param_types.empty? ? nil : param_types
      end

      def parse_prop(parent_class)
        # Parse a +prop :name, Type [, readonly: true|false]+ declaration.
        current_loc = loc
        advance # 'prop'

        if peek.kind != TOK_SYMBOL
          @errors << "#{@file}:#{peek.line}: expected symbol after 'prop', got '#{peek.value}'"
          advance while peek.kind != TOK_NEWLINE && peek.kind != TOK_EOF
          return nil
        end

        raw_name = advance.value # symbol value (without colon)
        expect(TOK_COMMA, ",")

        type_node = parse_type

        is_readonly = false
        embed_always = false
        initializer = nil

        # Check for optional trailing +readonly: true+, +embed_always: true+
        # or +default: value+
        option_error = false
        while peek.kind == TOK_COMMA
          advance # ','

          if check_ident("embed_always")
            # N-093: the native spelling of the +@embedAlways+ directive.
            advance # 'embed_always'
            expect(TOK_COLON, ":")
            if peek.kind == TOK_TRUE
              advance
              embed_always = true
            elsif peek.kind == TOK_FALSE
              advance
              embed_always = false
            else
              bad_boolean_prop_option("embed_always")
              option_error = true
              break
            end
          elsif check_ident("readonly")
            advance # 'readonly'
            expect(TOK_COLON, ":")
            if peek.kind == TOK_TRUE
              advance
              is_readonly = true
            elsif peek.kind == TOK_FALSE
              advance
              is_readonly = false
            else
              bad_boolean_prop_option("readonly")
              option_error = true
              break
            end
          elsif check_ident("default")
            advance # 'default'
            expect(TOK_COLON, ":")
            if peek.kind == TOK_NIL
              # N-414: +nil+ is not a Rúnar literal; refused, never read as 0.
              @errors << "#{@file}:#{peek.line}:#{peek.col}: prop default 'nil' is not a literal (expected a number, true, false or a hex string)"
              advance # 'nil'
            else
              initializer = parse_unary
            end
          else
            # N-301: an unknown option (e.g. a typo of +embed_always+) is
            # refused, never silently dropped. Same text in all seven tiers.
            @errors << "#{@file}:#{peek.line}:#{peek.col}: unknown prop option '#{peek.value}' (expected readonly, embed_always or default)"
            option_error = true
            break
          end
        end

        # N-413: nothing may follow the type or an option value except +,+
        # (the next option) or end of line, so +default: 1 + 2+ is refused
        # rather than silently truncated to its first operand. Same text in
        # all seven tiers.
        if !option_error && peek.kind != TOK_NEWLINE && peek.kind != TOK_EOF
          @errors << "#{@file}:#{peek.line}:#{peek.col}: unexpected '#{peek.value}' in prop declaration (expected ',' or end of line)"
        end

        # In stateless contracts (SmartContract and UnsafeSmartContract), all
        # properties are always readonly.
        is_readonly = true if parent_class == "SmartContract" || parent_class == "UnsafeSmartContract"

        # Skip rest of line
        advance while peek.kind != TOK_NEWLINE && peek.kind != TOK_EOF

        PropertyNode.new(
          name: declare(raw_name),
          type: type_node,
          readonly: is_readonly,
          initializer: initializer,
          embed_always: embed_always,
          source_location: current_loc
        )
      end

      # This parser's error-string convention: +file:line:col: message+.
      def located_message(location, message)
        "#{@file}:#{location.line}:#{location.column}: #{message}"
      end

      # N-313: +readonly:+ and +embed_always:+ take a literal +true+ or +false+.
      # Any other value is refused, never silently dropped. Same text in all
      # seven tiers.
      def bad_boolean_prop_option(option)
        tok = peek
        got = [TOK_NEWLINE, TOK_EOF].include?(tok.kind) ? "<end of line>" : tok.value
        @errors << "#{@file}:#{tok.line}:#{tok.col}: invalid value '#{got}' for prop option '#{option}' (expected true or false)"
      end

      def parse_type
        # Parse a Ruby type name, including +FixedArray[T, N]+.
        tok = advance
        raw_name = tok.value

        # FixedArray[T, N] style generic
        if raw_name == "FixedArray" && peek.kind == TOK_LBRACKET
          advance # '['
          elem_type = nested { parse_type }
          expect(TOK_COMMA, ",")
          size_tok = expect(TOK_NUMBER, "number")
          size = size_tok.value.to_i
          expect(TOK_RBRACKET, "]")
          return FixedArrayType.new(element: elem_type, length: size)
        end

        Frontend.map_rb_type(raw_name)
      end

      def parse_method(pending_visibility, pending_param_types)
        # Parse a +def name(params...) ... end+ method definition.
        current_loc = loc
        expect(TOK_DEF, "def")

        name_tok = advance
        # N-050: `def self.m` / `def Vault.m` declares a singleton (class-level)
        # method, not a contract method.
        if peek.kind == TOK_DOT
          advance # '.'
          name_tok = advance
          @errors << "#{@file}:#{name_tok.line}:#{name_tok.col}: #{Frontend.static_method_message(name_tok.value)}"
        end
        raw_name = name_tok.value

        # Reset local variable tracking for this method scope
        @declared_locals = Set.new

        # Parse parameters (parentheses optional for no-arg methods)
        if peek.kind == TOK_LPAREN
          expect(TOK_LPAREN, "(")
          params = parse_params(pending_param_types)
          expect(TOK_RPAREN, ")")
        else
          params = []
        end
        @method_params = Set.new(params.map(&:name))

        skip_newlines

        body = parse_statements
        expect(TOK_END, "end")

        # +initialize+ maps to +constructor+
        if raw_name == "initialize"
          return MethodNode.new(
            name: "constructor",
            params: params,
            body: body,
            visibility: "public",
            source_location: current_loc
          )
        end

        is_public = pending_visibility == "public"
        method_name = declare(raw_name)
        # F-0284: the class loop finds the constructor by this name.
        if method_name == "constructor"
          @errors << "#{@file}:#{name_tok.line}:#{name_tok.col}: #{Frontend::METHOD_NAMED_CONSTRUCTOR}"
        end

        MethodNode.new(
          name: method_name,
          params: params,
          body: body,
          visibility: is_public ? "public" : "private",
          source_location: current_loc
        )
      end

      def parse_params(param_types)
        # Parse a comma-separated parameter list (names only in Ruby).
        params = []

        while peek.kind != TOK_RPAREN && peek.kind != TOK_EOF
          name_tok = advance
          raw_name = name_tok.value
          camel_name = declare(raw_name)

          type_node = nil
          type_node = param_types[raw_name] if param_types

          params << ParamNode.new(
            name: camel_name,
            type: type_node || CustomType.new(name: "unknown")
          )

          break unless match_tok(TOK_COMMA)
        end

        params
      end

      def auto_generate_constructor(properties)
        # Generate a default constructor from property declarations.
        #
        # Produces:
        #   super(prop1, prop2, ...)
        #   @prop1 = prop1
        #   @prop2 = prop2
        #   ...

        # Exclude properties that have initializers (they don't need constructor params)
        required_props = properties.select { |p| p.initializer.nil? }

        params = required_props.map do |p|
          ParamNode.new(name: p.name, type: p.type)
        end

        super_args = required_props.map do |p|
          Identifier.new(name: p.name)
        end

        default_loc = SourceLocation.new(file: @file, line: 1, column: 0)

        super_call = ExpressionStmt.new(
          expr: CallExpr.new(
            callee: Identifier.new(name: "super"),
            args: super_args
          ),
          source_location: default_loc
        )

        assignments = required_props.map do |p|
          AssignmentStmt.new(
            target: PropertyAccessExpr.new(property: p.name),
            value: Identifier.new(name: p.name),
            source_location: default_loc
          )
        end

        MethodNode.new(
          name: "constructor",
          params: params,
          body: [super_call, *assignments],
          visibility: "public",
          source_location: default_loc
        )
      end

      # -------------------------------------------------------------------
      # Statements
      # -------------------------------------------------------------------

      # F-0217: Ruby keywords that this parser has no token for. None of them can
      # start a statement as a name; a property of that name made `begin` or
      # `break` a statement without effect.
      RB_RESERVED_STATEMENT_WORDS = %w[
        alias begin break case ensure module next redo rescue
        retry then undef until when while yield
      ].freeze

      def parse_statements
        # Parse statements until +end+, +elsif+, +else+, or EOF.
        stmts = []

        @block_depth += 1
        while peek.kind != TOK_END && peek.kind != TOK_ELSIF &&
              peek.kind != TOK_ELSE && peek.kind != TOK_EOF
          skip_newlines
          break if peek.kind == TOK_END || peek.kind == TOK_ELSIF ||
                   peek.kind == TOK_ELSE || peek.kind == TOK_EOF

          reported = @errors.length
          stmt = parse_statement
          stmts << stmt unless stmt.nil?
          # F-0217: a statement ends at its line break or at a block closer. Without
          # this, `x = 0 if false` left the modifier `if` to open a block that a later
          # `end` closed, with the statements between them as its body. Not reported
          # when the statement already was.
          nxt = peek
          if @errors.length == reported &&
             ![TOK_NEWLINE, TOK_EOF, TOK_END, TOK_ELSE, TOK_ELSIF].include?(nxt.kind)
            @errors << "#{@file}:#{nxt.line}:#{nxt.col}: #{Frontend.unsupported_statement_message(nxt.value)}"
            advance until peek.kind == TOK_NEWLINE || peek.kind == TOK_EOF
          end
          skip_newlines
        end
        @block_depth -= 1

        stmts
      end

      def parse_statement
        nested { parse_statement_inner }
      end

      def parse_statement_inner
        current_loc = loc
        kind = peek.kind

        return parse_assert_statement(current_loc) if kind == TOK_ASSERT
        return parse_if_statement(current_loc)     if kind == TOK_IF
        return parse_unless_statement(current_loc)  if kind == TOK_UNLESS
        return parse_for_statement(current_loc)     if kind == TOK_FOR
        return parse_return_statement(current_loc)  if kind == TOK_RETURN
        return parse_super_call(current_loc)        if kind == TOK_SUPER
        return parse_ivar_statement(current_loc)    if kind == TOK_IVAR
        if kind == TOK_IDENT && !RB_RESERVED_STATEMENT_WORDS.include?(peek.value)
          return parse_ident_statement(current_loc)
        end

        # N-053: a token that can begin an expression begins an expression
        # statement (a private helper's last one is its implicit return
        # value); any other token is refused. Skipping it dropped `!` / `(` /
        # literals.
        if RB_EXPR_START_KINDS.include?(kind)
          return ExpressionStmt.new(expr: parse_expression, source_location: current_loc)
        end
        tok = advance
        @errors << "#{@file}:#{tok.line}:#{tok.col}: #{Frontend.unsupported_statement_message(tok.value)}"
        nil
      end

      def parse_assert_statement(current_loc)
        kw = advance # 'assert'
        # F-0186: `assert(` with no space is a call -- its argument is the
        # parenthesised expression alone, as in Ruby, where `assert(x) || y`
        # asserts only x. `assert (x) || y` and `assert x || y` are command
        # calls whose argument is the whole expression.
        open_tok = peek
        if open_tok.kind == TOK_LPAREN && open_tok.line == kw.line && open_tok.col == kw.col + "assert".length
          advance
          expr = parse_strict_expression
          expect(TOK_RPAREN, ")")
        else
          # X-0029: a command call. A keyword `or` / `and` at depth 0 of its
          # argument is noted while parsing (note_cmd_assert_keyword) and
          # refused below at that keyword.
          @cmd_assert_arg_start = @pos
          @cmd_assert_scanned = @pos
          @cmd_assert_depth = 0
          @cmd_assert_keyword = nil
          begin
            expr = parse_expression
          ensure
            @cmd_assert_arg_start = nil
          end
        end
        keyword = @cmd_assert_keyword
        @cmd_assert_keyword = nil
        # Nothing may follow the argument on the same line except a block
        # closer (`end` / `else` / `elsif`): a trailing operator, modifier or
        # statement would otherwise apply to assert's result (or be
        # mis-parsed as a block `if`), never to the condition.
        nxt = keyword || peek
        if keyword || ![TOK_NEWLINE, TOK_EOF, TOK_END, TOK_ELSE, TOK_ELSIF].include?(nxt.kind)
          @errors << "#{@file}:#{nxt.line}:#{nxt.col}: #{Frontend.unsupported_statement_message(nxt.value)}"
          advance until peek.kind == TOK_NEWLINE || peek.kind == TOK_EOF
        end
        ExpressionStmt.new(
          expr: CallExpr.new(
            callee: Identifier.new(name: "assert"),
            args: [expr]
          ),
          source_location: current_loc
        )
      end

      def parse_if_statement(current_loc)
        advance # 'if'
        condition = parse_expression
        skip_newlines

        # Variables declared inside an if/elsif/else branch are scoped to
        # that branch in the typechecker. The parser must mirror that
        # scoping so a `name = expr` reappearing in a sibling branch (or in
        # a sibling top-level if-without-else block) is emitted as a fresh
        # variable_decl, not an assignment against an out-of-scope local.
        # Without this, sibling re-declarations trigger spurious "Undefined
        # variable" errors in the typechecker. Mirrors the canonical
        # TS/Python lexical-scope semantics.
        locals_before_then = @declared_locals.dup
        then_stmts = parse_statements
        @declared_locals = locals_before_then.dup

        else_stmts = nil

        if peek.kind == TOK_ELSIF
          elif_loc = loc
          else_stmts = [nested { parse_elsif_statement(elif_loc) }]
          @declared_locals = locals_before_then.dup
        elsif peek.kind == TOK_ELSE
          advance # 'else'
          skip_newlines
          else_stmts = parse_statements
          @declared_locals = locals_before_then.dup
        end

        expect(TOK_END, "end")

        IfStmt.new(
          condition: condition,
          then: then_stmts,
          else_: else_stmts || [],
          source_location: current_loc
        )
      end

      def parse_elsif_statement(current_loc)
        advance # 'elsif'
        condition = parse_expression
        skip_newlines

        # Same scope discipline as parse_if_statement -- save and restore
        # @declared_locals so a sibling branch can re-declare a local.
        locals_before_then = @declared_locals.dup
        then_stmts = parse_statements
        @declared_locals = locals_before_then.dup

        else_stmts = nil

        if peek.kind == TOK_ELSIF
          elif_loc = loc
          else_stmts = [nested { parse_elsif_statement(elif_loc) }]
          @declared_locals = locals_before_then.dup
        elsif peek.kind == TOK_ELSE
          advance # 'else'
          skip_newlines
          else_stmts = parse_statements
          @declared_locals = locals_before_then.dup
        end

        # Note: the outer +end+ is consumed by the parent +parse_if_statement+.
        # +elsif+ branches do not consume their own +end+.

        IfStmt.new(
          condition: condition,
          then: then_stmts,
          else_: else_stmts || [],
          source_location: current_loc
        )
      end

      def parse_unless_statement(current_loc)
        advance # 'unless'
        raw_condition = parse_expression
        skip_newlines

        body = parse_statements
        expect(TOK_END, "end")

        # +unless cond+ maps to +if !cond+
        condition = UnaryExpr.new(op: "!", operand: raw_condition)

        IfStmt.new(
          condition: condition,
          then: body,
          else_: [],
          source_location: current_loc
        )
      end

      # Destructure +<receiver>.downto(<bound>)+ -- the Ruby countdown header.
      #
      # Returns nil for every other expression, including +downto+ with the
      # wrong arity, so a malformed header falls through to the range-operator
      # branch and gets that branch's diagnostic rather than silently becoming
      # a loop.
      def match_downto_call(expr)
        return nil unless expr.is_a?(CallExpr)
        return nil unless expr.callee.is_a?(MemberExpr)
        return nil unless expr.callee.property == "downto"
        return nil unless expr.args.length == 1

        [expr.callee.object, expr.args[0]]
      end

      def parse_for_statement(current_loc)
        advance # 'for'

        iter_tok = advance # loop variable name
        var_name = declare(iter_tok.value)
        # F-0428: Ruby keeps the `for` variable bound after the loop; Rúnar
        # scopes it to the body. A loop variable that names an existing local
        # or parameter would leave reads after the loop on the old value.
        if @declared_locals.include?(var_name) || @method_params.include?(var_name)
          @errors << "#{@file}:#{iter_tok.line}:#{iter_tok.col}: #{Frontend.loop_variable_rebind_message(iter_tok.value)}"
        else
          @loop_vars << [var_name, iter_tok.value, iter_tok.line, iter_tok.col]
        end

        expect(TOK_IN, "in")

        start_expr = parse_expression

        # Three loop headers, all of them real Ruby that iterates exactly these
        # values:
        #
        #   for i in 0...n       -> 0, 1, ... n-1  (exclusive, ascending)
        #   for i in 0..n        -> 0, 1, ... n    (inclusive, ascending)
        #   for i in n.downto(m) -> n, n-1, ... m  (inclusive, DESCENDING)
        #
        # +downto+ is what lets the Ruby surface spell a countdown. Ruby's
        # range operators only ever ascend -- +(5..2)+ is empty -- so
        # +step = -1+ was unreachable from this surface, and no fixture could
        # exercise it across all nine. +Integer#downto+ is the language's own
        # countdown verb, it returns an Enumerator, and +for x in enum+ is
        # valid Ruby over one.
        #
        # +5.downto(2)+ is a postfix method call, so the start-expression
        # parser has already consumed the whole header by the time we get here.
        # Match on the shape it produced rather than on the tokens.
        is_exclusive = false
        descending = false
        downto = match_downto_call(start_expr)
        if downto
          start_expr, end_expr = downto
          descending = true
          is_exclusive = false # downto's bound is inclusive
        else
          # Expect range operator +..+ (inclusive) or +...+ (exclusive).
          if peek.kind == TOK_DOTDOTDOT
            is_exclusive = true
            advance
          elsif peek.kind == TOK_DOTDOT
            is_exclusive = false
            advance
          else
            @errors << "#{@file}:#{peek.line}: expected range operator '..' or '...', or '.downto(n)', in for loop"
          end

          end_expr = parse_expression
        end

        # Optional +do+ keyword
        match_tok(TOK_DO)
        skip_newlines

        # Snapshot/restore @declared_locals around the loop body so locals declared inside
        # the loop do not leak into the surrounding scope, and pre-declare the
        # loop variable so the body parser sees `i = e` as an ASSIGNMENT to it
        # rather than a shadowing declaration (F-0028: the loop variable is
        # read-only, and a shadow here hid the write from that rule). Mirrors
        # 01-parse-ruby.ts.
        locals_before_body = @declared_locals.dup
        @declared_locals << var_name
        body = parse_statements
        @declared_locals = locals_before_body
        expect(TOK_END, "end")

        # Construct a C-style for loop AST node (same as TS reference)
        loop_var_loc = SourceLocation.new(file: @file, line: iter_tok.line, column: iter_tok.col)
        init = VariableDeclStmt.new(
          name: var_name,
          type: PrimitiveType.new(name: "bigint"),
          mutable: true,
          init: start_expr,
          source_location: loop_var_loc
        )

        cmp_op =
          if descending
            ">="
          elsif is_exclusive
            "<"
          else
            "<="
          end

        condition = BinaryExpr.new(
          op: cmp_op,
          left: Identifier.new(name: var_name),
          right: end_expr
        )

        update_expr =
          if descending
            DecrementExpr.new(operand: Identifier.new(name: var_name), prefix: false)
          else
            IncrementExpr.new(operand: Identifier.new(name: var_name), prefix: false)
          end
        update = ExpressionStmt.new(expr: update_expr, source_location: current_loc)

        ForStmt.new(
          init: init,
          condition: condition,
          update: update,
          body: body,
          source_location: current_loc
        )
      end

      def parse_return_statement(current_loc)
        advance # 'return'
        value = nil
        if peek.kind != TOK_NEWLINE && peek.kind != TOK_END && peek.kind != TOK_EOF
          value = parse_strict_expression
        end
        ReturnStmt.new(value: value, source_location: current_loc)
      end

      def parse_super_call(current_loc)
        # Parse +super(args...)+ in a constructor.
        advance # 'super'
        expect(TOK_LPAREN, "(")
        args = []
        while peek.kind != TOK_RPAREN && peek.kind != TOK_EOF
          args << parse_strict_expression
          break unless match_tok(TOK_COMMA)
        end
        expect(TOK_RPAREN, ")")
        ExpressionStmt.new(
          expr: CallExpr.new(
            callee: Identifier.new(name: "super"),
            args: args
          ),
          source_location: current_loc
        )
      end

      def parse_ivar_statement(current_loc)
        # Parse +@var = expr+, +@var[i] = expr+, +@var += expr+, or
        # +@var+ as expression.
        start = @pos
        ivar_tok = advance # ivar token
        raw_name = ivar_tok.value
        prop_name = Frontend.snake_to_camel(raw_name)
        target = PropertyAccessExpr.new(property: prop_name)

        # Consume +[index]+ postfixes so that +@var[i] = expr+ is
        # recognised as an assignment statement rather than being
        # split into an orphan read and a rogue rhs.
        while peek.kind == TOK_LBRACKET
          advance # '['
          index = parse_strict_expression
          unless match_tok(TOK_RBRACKET)
            # Recover gracefully; parser will emit a diagnostic.
            break
          end
          target = IndexAccessExpr.new(object: target, index: index)
        end

        # Simple assignment: @var = expr | @var[i] = expr
        if match_tok(TOK_ASSIGN)
          value = parse_strict_expression
          return AssignmentStmt.new(target: target, value: value, source_location: current_loc)
        end

        # Compound assignment: @var += expr, @var -= expr, etc.
        op_kind = peek.kind
        if COMPOUND_OPS.key?(op_kind)
          advance
          right = parse_strict_expression
          value = BinaryExpr.new(op: COMPOUND_OPS[op_kind], left: target, right: right)
          return AssignmentStmt.new(target: target, value: value, source_location: current_loc)
        end

        # Expression statement: bare +@var+, +@var.method(...)+, or a private
        # helper's implicit return such as +@x + 1+. N-053: re-parse from the
        # ivar as a whole expression; continuing only the postfix chain left
        # +' + 1'+ behind, and the statement dispatcher skipped it.
        @pos = start
        ExpressionStmt.new(expr: parse_expression, source_location: current_loc)
      end

      def parse_ident_statement(current_loc)
        # Parse a statement starting with an identifier.
        name_tok = peek
        raw_name = name_tok.value

        # Simple +name = expr+ (variable declaration or reassignment)
        if peek_ahead(1).kind == TOK_ASSIGN
          advance # consume ident
          advance # consume '='
          value = parse_strict_expression
          camel_name = declare(raw_name)

          if @declared_locals.include?(camel_name)
            return AssignmentStmt.new(
              target: Identifier.new(name: camel_name),
              value: value,
              source_location: current_loc
            )
          end
          # F-0035: a block-local declaration that shadows a parameter is refused.
          if @block_depth > 1 && @method_params.include?(camel_name)
            @errors << "#{@file}:#{name_tok.line}:#{name_tok.col}: #{Frontend.parameter_rebind_in_block_message(raw_name)}"
          end
          @declared_locals << camel_name
          return VariableDeclStmt.new(
            name: camel_name,
            mutable: true,
            init: value,
            source_location: current_loc
          )
        end

        # Parse as expression
        expr = parse_expression

        # Simple assignment (e.g. +a.b = expr+)
        if match_tok(TOK_ASSIGN)
          value = parse_strict_expression
          return AssignmentStmt.new(target: expr, value: value, source_location: current_loc)
        end

        # Compound assignment
        op_kind = peek.kind
        if COMPOUND_OPS.key?(op_kind)
          advance
          right = parse_strict_expression
          value = BinaryExpr.new(op: COMPOUND_OPS[op_kind], left: expr, right: right)
          return AssignmentStmt.new(target: expr, value: value, source_location: current_loc)
        end

        ExpressionStmt.new(expr: expr, source_location: current_loc)
      end

      # -------------------------------------------------------------------
      # Expressions (precedence climbing)
      # -------------------------------------------------------------------

      def parse_expression
        return nested { parse_ternary } if @kw_scan_active

        # X-0030: a statement-level expression; scanned once it is parsed. A
        # command-form assert argument whose depth-0 keyword X-0029 already
        # refuses is left to that one diagnostic.
        start = @pos
        strict = @kw_strict_next
        @kw_strict_next = false
        armed = @cmd_assert_arg_start == start
        @kw_scan_active = true
        begin
          expr = nested { parse_ternary }
        ensure
          @kw_scan_active = false
        end
        check_keyword_mix(start, @pos, strict) unless armed && !@cmd_assert_keyword.nil?
        expr
      end

      # X-0030: parse an expression that may not hold an `or` / `and` at its
      # depth 0: an assignment right-hand side (rule R1 of check_keyword_mix),
      # a `return` value, or an argument or index parsed on its own (rule R5).
      def parse_strict_expression
        @kw_strict_next = true
        parse_expression
      end

      # Whether token i is a `(` right after token i-1 on the same line, as in
      # `f(` and `not(`.
      def paren_touches?(i)
        paren = @tokens[i]
        return false if i < 1 || paren.nil? || paren.kind != TOK_LPAREN

        word = @tokens[i - 1]
        word.line == paren.line && word.col + word.value.length == paren.col
      end

      # Whether Ruby refuses the `not` at token i unless a `(` touches it (rule
      # R6 of check_keyword_mix).
      def not_needs_parens?(i)
        case @tokens[i - 1].kind
        when TOK_PIPEPIPE, TOK_AMPAMP, TOK_QUESTION, TOK_COLON, TOK_COMMA then true
        when TOK_LBRACKET
          # After a value the `[` is an index, not an array literal.
          ![TOK_IDENT, TOK_IVAR, TOK_NUMBER, TOK_STRING, TOK_HEXSTRING, TOK_TRUE, TOK_FALSE, TOK_NIL,
            TOK_RPAREN, TOK_RBRACKET].include?(@tokens[i - 2].kind)
        else false
        end
      end

      # X-0030: refuse a keyword `or` / `and` / `not` wherever this parser's
      # reading can differ from Ruby's. Ruby gives `or` / `and` equal
      # precedence (left-associative) below `=`, `?:`, `||` and `&&`, and
      # `not` an operand that runs up to the next `or` / `and`; this parser
      # reads them as `||` / `&&` / `!` at their levels. Scanned over the
      # tokens [start, end) of one statement-level expression, per
      # parenthesis/bracket group, a `,` starting a new group:
      #   R1 (strict, an assignment right-hand side): an `or` / `and` at
      #      depth 0 (`x = a or b` is `(x = a) or b` in Ruby);
      #   R2: an `and` to the right of an `or` (`b or d and e` is
      #      `(b or d) and e`);
      #   R3: an `or` / `and` beside `||`, `&&` or `?`, reported at the
      #      group's first keyword (`b || d and e`, `b or d ? e : f`);
      #   R4: a `not` followed in its group by `||`, `&&` or `?` before the
      #      next `or` / `and` (`not b || d` is `not (b || d)`).
      # And, because Ruby itself gives a SyntaxError:
      #   R5: an `or` / `and` directly in call parentheses (`f(b or d)`; not
      #      `f (b or d)`), in `[...]`, or in a `return` value;
      #   R6: a `not` right after `||`, `&&`, `?`, `:`, `,` or the `[` of an
      #      array literal, unless `(` touches it (`b || not(d)` is Ruby);
      #   R7: a second `==` / `!=` in one comparison (`b == d == e`).
      # And, because Ruby reads `not(x) == y` as `(!x) == y`:
      #   R8: a `not` whose `(` touches it, when an operator follows the
      #      matching `)`.
      # The earliest offending token is reported with the X-0029 sentence.
      def check_keyword_mix(start, finish, strict)
        fresh = lambda do |in_strict|
          { strict: in_strict, saw_eq: false, first_kw: -1, saw_or: false, and_after_or: -1, saw_sym: false,
            pending_not: -1, not_hit: -1, not_at: -1 }
        end
        best = -1
        take = ->(i) { best = i if i >= 0 && (best.negative? || i < best) }
        judge = lambda do |g|
          take.call(g[:first_kw]) if g[:strict] || g[:saw_sym]
          take.call(g[:and_after_or])
          take.call(g[:not_hit])
        end
        stack = [fresh.call(strict)]
        i = start
        while i < finish && i < @tokens.length
          g = stack.last
          kind = @tokens[i].kind
          case kind
          when TOK_LPAREN
            stack << fresh.call(paren_touches?(i) && @tokens[i - 1].kind == TOK_IDENT)
            stack.last[:not_at] = i - 1 if paren_touches?(i) && @tokens[i - 1].kind == TOK_NOT
          when TOK_LBRACKET
            stack << fresh.call(true)
          when TOK_RPAREN, TOK_RBRACKET
            if stack.length > 1
              judge.call(stack.pop)
              follow = [TOK_RPAREN, TOK_RBRACKET, TOK_COMMA, TOK_OR, TOK_AND, TOK_PIPEPIPE, TOK_AMPAMP, TOK_QUESTION, TOK_COLON]
              take.call(g[:not_at]) if i + 1 < finish && !follow.include?(@tokens[i + 1].kind)
            end
          when TOK_COMMA
            judge.call(g)
            stack[-1] = fresh.call(g[:strict])
          when TOK_EQEQ, TOK_NOTEQ
            take.call(i) if g[:saw_eq]
            g[:saw_eq] = true
          when TOK_COLON
            g[:saw_eq] = false
          when TOK_OR, TOK_AND
            g[:first_kw] = i if g[:first_kw].negative?
            if kind == TOK_OR
              g[:saw_or] = true
            elsif g[:saw_or] && g[:and_after_or].negative?
              g[:and_after_or] = i
            end
            g[:pending_not] = -1
            g[:saw_eq] = false
          when TOK_NOT
            g[:pending_not] = i if g[:pending_not].negative?
            take.call(i) if not_needs_parens?(i) && !paren_touches?(i + 1)
          when TOK_PIPEPIPE, TOK_AMPAMP, TOK_QUESTION
            g[:saw_sym] = true
            g[:saw_eq] = false
            g[:not_hit] = g[:pending_not] if g[:pending_not] >= 0 && g[:not_hit].negative?
          end
          i += 1
        end
        judge.call(stack.pop) until stack.empty?
        return if best.negative?

        t = @tokens[best]
        @errors << "#{@file}:#{t.line}:#{t.col}: #{Frontend.unsupported_statement_message(t.value)}"
      end

      def parse_ternary
        expr = parse_or
        if peek.kind == TOK_QUESTION
          advance # '?'
          consequent = parse_expression
          expect(TOK_COLON, ":")
          alternate = parse_expression
          return TernaryExpr.new(condition: expr, consequent: consequent, alternate: alternate)
        end
        expr
      end

      def parse_or
        start = loc
        left = parse_and
        while peek.kind == TOK_OR || peek.kind == TOK_PIPEPIPE
          note_cmd_assert_keyword if peek.kind == TOK_OR
          advance
          right = parse_and
          left = BinaryExpr.new(op: "||", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_and
        start = loc
        left = parse_not
        while peek.kind == TOK_AND || peek.kind == TOK_AMPAMP
          note_cmd_assert_keyword if peek.kind == TOK_AND
          advance
          right = parse_not
          left = BinaryExpr.new(op: "&&", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_not
        op_loc = loc
        # F-0133: only the keyword `not` binds below `==`/`<`. `!` binds tighter
        # than every binary operator (`!a == b` is `(!a) == b` in Ruby), so it
        # is parsed in parse_unary.
        if peek.kind == TOK_NOT
          advance
          operand = nested { parse_not }
          return UnaryExpr.new(op: "!", operand: operand, source_location: op_loc)
        end
        parse_bitwise_or
      end

      # F-0296: refuse +expr+ at the operator the parser is on.
      def refuse_precedence(expr)
        tok = peek
        @errors << "#{@file}:#{tok.line}:#{tok.col}: #{Frontend.host_precedence_message('.runar.rb', 'Ruby', expr)}"
      end

      def parse_bitwise_or
        start = loc
        left = parse_bitwise_xor
        while peek.kind == TOK_PIPE
          advance
          right = parse_bitwise_xor
          left = BinaryExpr.new(op: "|", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_bitwise_xor
        start = loc
        at = @pos
        left = parse_bitwise_and
        # F-0296: Ruby gives `|` and `^` one level, so `a | b ^ c` is `(a | b) ^ c`
        # there and `a | (b ^ c)` here. Refused; `a ^ b | c` reads the same in both.
        refuse_precedence("a | b ^ c") if @tokens[at - 1].kind == TOK_PIPE && peek.kind == TOK_CARET
        while peek.kind == TOK_CARET
          advance
          right = parse_bitwise_and
          left = BinaryExpr.new(op: "^", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_bitwise_and
        start = loc
        left = parse_equality
        while peek.kind == TOK_AMP
          advance
          right = parse_equality
          left = BinaryExpr.new(op: "&", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_equality
        start = loc
        left = parse_comparison
        loop do
          kind = peek.kind
          if kind == TOK_EQEQ
            advance
            right = parse_comparison
            left = BinaryExpr.new(op: "===", left: left, right: right, source_location: start)
          elsif kind == TOK_NOTEQ
            advance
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
        loop do
          kind = peek.kind
          if kind == TOK_LT
            advance
            right = parse_shift
            left = BinaryExpr.new(op: "<", left: left, right: right, source_location: start)
          elsif kind == TOK_LTEQ
            advance
            right = parse_shift
            left = BinaryExpr.new(op: "<=", left: left, right: right, source_location: start)
          elsif kind == TOK_GT
            advance
            right = parse_shift
            left = BinaryExpr.new(op: ">", left: left, right: right, source_location: start)
          elsif kind == TOK_GTEQ
            advance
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
        left = parse_add_sub
        loop do
          kind = peek.kind
          if kind == TOK_LSHIFT
            advance
            right = parse_add_sub
            left = BinaryExpr.new(op: "<<", left: left, right: right, source_location: start)
          elsif kind == TOK_RSHIFT
            advance
            right = parse_add_sub
            left = BinaryExpr.new(op: ">>", left: left, right: right, source_location: start)
          else
            break
          end
        end
        left
      end

      def parse_add_sub
        start = loc
        left = parse_mul_div
        loop do
          kind = peek.kind
          if kind == TOK_PLUS
            advance
            right = parse_mul_div
            left = BinaryExpr.new(op: "+", left: left, right: right, source_location: start)
          elsif kind == TOK_MINUS
            advance
            right = parse_mul_div
            left = BinaryExpr.new(op: "-", left: left, right: right, source_location: start)
          else
            break
          end
        end
        left
      end

      def parse_mul_div
        start = loc
        left = parse_unary
        loop do
          kind = peek.kind
          if kind == TOK_STAR
            advance
            right = parse_unary
            left = BinaryExpr.new(op: "*", left: left, right: right, source_location: start)
          elsif kind == TOK_SLASH
            advance
            right = parse_unary
            left = BinaryExpr.new(op: "/", left: left, right: right, source_location: start)
          elsif kind == TOK_PERCENT
            advance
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
        kind = peek.kind
        if kind == TOK_MINUS
          advance
          return UnaryExpr.new(op: "-", operand: nested { parse_unary }, source_location: op_loc)
        end
        if kind == TOK_TILDE
          advance
          return UnaryExpr.new(op: "~", operand: nested { parse_unary }, source_location: op_loc)
        end
        if kind == TOK_BANG
          advance
          return UnaryExpr.new(op: "!", operand: nested { parse_unary }, source_location: op_loc)
        end
        parse_power
      end

      def parse_power
        at = @pos
        base = parse_postfix
        # F-0296: Ruby binds `~` tighter than `**`; this parser does not.
        refuse_precedence("~a ** b") if @tokens[at - 1].kind == TOK_TILDE && peek.kind == TOK_STARSTAR
        # +**+ is right-associative and maps to +pow(base, exp)+
        if peek.kind == TOK_STARSTAR
          advance
          exp = nested { parse_power } # right-recursive for right-associativity
          return CallExpr.new(
            callee: Identifier.new(name: "pow"),
            args: [base, exp]
          )
        end
        base
      end

      def parse_postfix
        expr = parse_primary
        parse_postfix_from(expr)
      end

      def parse_postfix_from(expr)
        # Parse postfix operations (method calls, property access, indexing).
        loop do
          kind = peek.kind

          # Method call or property access: +expr.name+ or +expr.name(...)+
          if kind == TOK_DOT
            advance # '.'
            prop_tok = advance
            prop_name = Frontend.map_builtin_name(prop_tok.value)

            if peek.kind == TOK_LPAREN
              args = parse_call_args
              if expr.is_a?(Identifier) && expr.name == "this"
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
              # Property access
              # F-0254: +@x+ is the contract property; +this+ is an ordinary name
              # in Ruby and is never folded into the receiver.
              expr = MemberExpr.new(object: expr, property: prop_name)
            end
            next
          end

          # Function call: +expr(args...)+
          if kind == TOK_LPAREN
            args = parse_call_args
            expr = CallExpr.new(callee: expr, args: args)
            next
          end

          # Index access: +expr[index]+
          if kind == TOK_LBRACKET
            advance # '['
            index = parse_expression
            expect(TOK_RBRACKET, "]")
            expr = IndexAccessExpr.new(object: expr, index: index)
            next
          end

          break
        end

        expr
      end

      def parse_primary
        tok = peek
        kind = tok.kind

        # Number literal
        if kind == TOK_NUMBER
          advance
          return BigIntLiteral.new(value: Integer(tok.value, 0))
        end

        # Boolean literals
        if kind == TOK_TRUE
          advance
          return BoolLiteral.new(value: true)
        end
        if kind == TOK_FALSE
          advance
          return BoolLiteral.new(value: false)
        end

        # Hex string literal (single-quoted)
        if kind == TOK_HEXSTRING
          advance
          return ByteStringLiteral.new(value: tok.value, source_location: SourceLocation.new(file: @file, line: tok.line, column: tok.col))
        end

        # Double-quoted string literal
        if kind == TOK_STRING
          advance
          return ByteStringLiteral.new(value: tok.value, source_location: SourceLocation.new(file: @file, line: tok.line, column: tok.col))
        end

        # N-416: +nil+ is not a Rúnar value; refused, never read as 0.
        if kind == TOK_NIL
          @errors << "#{@file}:#{tok.line}:#{tok.col}: 'nil' is not a Rúnar value (use a number, true, false or a hex string)"
          advance
          return BigIntLiteral.new(value: 0)
        end

        # Instance variable: +@var+ -> property access
        if kind == TOK_IVAR
          advance
          prop_name = Frontend.snake_to_camel(tok.value)
          return PropertyAccessExpr.new(property: prop_name)
        end

        # Parenthesized expression
        if kind == TOK_LPAREN
          advance
          expr = parse_expression
          expect(TOK_RPAREN, ")")
          return expr
        end

        # Array literal: +[elem, ...]+
        if kind == TOK_LBRACKET
          advance
          elements = []
          while peek.kind != TOK_RBRACKET && peek.kind != TOK_EOF
            elements << parse_expression
            break unless match_tok(TOK_COMMA)
          end
          expect(TOK_RBRACKET, "]")
          return ArrayLiteralExpr.new(elements: elements)
        end

        # Identifier or function call (including +assert+ as identifier)
        if kind == TOK_IDENT || kind == TOK_ASSERT
          advance
          raw_name = tok.value
          name = Frontend.map_builtin_name(raw_name)
          return Identifier.new(name: name, source_location: SourceLocation.new(file: @file, line: tok.line, column: tok.col))
        end

        # +super+ as expression
        if kind == TOK_SUPER
          advance
          return Identifier.new(name: "super")
        end

        @errors << "#{@file}:#{tok.line}:#{tok.col}: unexpected token in expression: '#{tok.value.empty? ? tok.kind : tok.value}'"
        advance
        BigIntLiteral.new(value: 0)
      end

      def parse_call_args
        # Parse +(arg, arg, ...)+.
        expect(TOK_LPAREN, "(")
        args = []
        while peek.kind != TOK_RPAREN && peek.kind != TOK_EOF
          args << parse_expression
          break unless match_tok(TOK_COMMA)
        end
        expect(TOK_RPAREN, ")")
        args
      end
    end

    # -----------------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------------

    # Parse a Ruby-format Runar contract (.runar.rb) and return a ParseResult.
    #
    # @param source [String] the Ruby source code
    # @param file_name [String] the source file name
    # @return [ParseResult]
    def self.parse_ruby(source, file_name = "contract.runar.rb")
      # F-011: run the parser below and keep its tokenizer's diagnostics.
      # DoS-bound size guard, enforced at every exported parser entry, not
      # just _parse_source. N-136.
      RunarCompiler::Frontend::InputLimits.assert_source_bytes_under_limit(source)
      # X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
      lone_cr = RunarCompiler::Frontend::InputLimits.lone_cr_guard_result(source)
      return lone_cr unless lone_cr.nil?

      lex = []
      Frontend.with_lex_errors(
        InputLimits.with_nesting_limit(file_name) { _parse_ruby_tokens(source, file_name, lex) }, lex
      )
    end

    def self._parse_ruby_tokens(source, file_name, lex)
      lex_errors = []
      tokens = RubyTokens.tokenize(source, lex_errors, lex, file_name)
      unless lex_errors.empty?
        return ParseResult.new(errors: lex_errors.map { |e|
          Diagnostic.new(message: "#{file_name}: #{e}", severity: Severity::ERROR)
        })
      end
      parser = RbParser.new(tokens, file_name)
      parser.parse
    end
  end
end
