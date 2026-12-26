# frozen_string_literal: true

# Rust DSL format parser (.runar.rs) for the Runar compiler.
#
# Ported from compilers/python/runar_compiler/frontend/parser_rust.py
# and packages/runar-compiler/src/passes/01-parse-rust.ts.
# Hand-written tokenizer + recursive descent parser.
#
# Rust syntax conventions used in Runar contracts:
#   - `#[runar::contract]` or `#[runar::stateful_contract]` attribute
#   - `struct Name { field: Type, ... }` for properties
#   - plain `impl Name { ... }` block for methods (no attribute required)
#   - `pub fn` = public spending entry point, `fn` = private helper
#   - `#[readonly]` attribute for readonly struct fields
#   - `fn method_name(&self, param: Type) -> ReturnType { ... }`
#   - `fn init(...) -> Self { Self { field: value } }` for property initializers
#   - Type mapping: i64/i128 -> bigint, bool -> boolean, Vec<u8>/runar::ByteString -> ByteString
#   - `runar::assert(...)` -> assert(...)
#   - `self.property` -> PropertyAccessExpr
#   - snake_case -> camelCase conversion
#   - `for i in 0..n { }` range loops

require "set"
require_relative "ast_nodes"
require_relative "tail_return"
require_relative "diagnostic"
require_relative "parse_result"
require_relative "identifier_collision"
require_relative "input_limits"
require_relative "sighash_directive"
require_relative "constructor_writes"

module RunarCompiler
  module Frontend
    # D10 -- the diagnostic every tier shares. A `tx_preimage` field is the
    # implicit preimage of a stateful contract; in a contract that resolves to
    # stateless nothing checks it against the spending transaction.
    STATELESS_TX_PREIMAGE_MESSAGE =
      "a stateless contract cannot declare tx_preimage: nothing checks it against the spending transaction, " \
      "so every field read from it is unverified; use #[runar::stateful_contract], or take the preimage as a " \
      "method parameter and assert!(check_preimage(&preimage))"

    # -----------------------------------------------------------------------
    # Namespaced token constants for the Rust parser
    # -----------------------------------------------------------------------

    module RustTokens
      TOK_EOF         = 0
      TOK_IDENT       = 1
      TOK_NUMBER      = 2
      TOK_HEXSTRING   = 3
      TOK_STRING      = 4
      TOK_LPAREN      = 5   # (
      TOK_RPAREN      = 6   # )
      TOK_LBRACE      = 7   # {
      TOK_RBRACE      = 8   # }
      TOK_LBRACKET    = 9   # [
      TOK_RBRACKET    = 10  # ]
      TOK_SEMI        = 11  # ;
      TOK_COMMA       = 12  # ,
      TOK_DOT         = 13  # .
      TOK_COLON       = 14  # :
      TOK_COLONCOLON  = 15  # ::
      TOK_ARROW       = 16  # ->
      TOK_HASH        = 17  # #
      TOK_PLUS        = 18  # +
      TOK_MINUS       = 19  # -
      TOK_STAR        = 20  # *
      TOK_SLASH       = 21  # /
      TOK_PERCENT     = 22  # %
      TOK_EQEQ        = 23  # ==
      TOK_BANGEQ       = 24  # !=
      TOK_LT          = 25  # <
      TOK_LTEQ        = 26  # <=
      TOK_GT          = 27  # >
      TOK_GTEQ        = 28  # >=
      TOK_AMPAMP      = 29  # &&
      TOK_PIPEPIPE    = 30  # ||
      TOK_AMP         = 31  # &
      TOK_PIPE        = 32  # |
      TOK_CARET       = 33  # ^
      TOK_TILDE       = 34  # ~
      TOK_BANG        = 35  # !
      TOK_EQ          = 36  # =
      TOK_PLUSEQ      = 37  # +=
      TOK_MINUSEQ     = 38  # -=
      TOK_STAREQ      = 39  # *=
      TOK_SLASHEQ     = 40  # /=
      TOK_PERCENTEQ   = 41  # %=
      TOK_PLUSPLUS     = 42  # ++
      TOK_MINUSMINUS  = 43  # --
      TOK_LSHIFT      = 44  # <<
      TOK_RSHIFT      = 45  # >>
      TOK_DOTDOT      = 46  # ..
      TOK_ASSERT_MACRO = 47 # assert!
      # Keywords
      TOK_USE         = 50
      TOK_STRUCT      = 51
      TOK_IMPL        = 52
      TOK_FN          = 53
      TOK_PUB         = 54
      TOK_LET         = 55
      TOK_MUT         = 56
      TOK_IF          = 57
      TOK_ELSE        = 58
      TOK_FOR         = 59
      TOK_RETURN      = 60
      TOK_IN          = 61
      TOK_TRUE        = 62
      TOK_FALSE       = 63
      TOK_SELF        = 64
    end

    # A single token produced by the Rust tokenizer.
    # F-026: +raw+ is a number token's text as written; +neg_only+ marks a
    # signed-suffix minimum (`128i8`), legal only under a unary minus.
    RustToken = Struct.new(:kind, :value, :line, :col, :raw, :neg_only, keyword_init: true)

    # -----------------------------------------------------------------------
    # Name conversion: Rust snake_case -> camelCase
    # -----------------------------------------------------------------------

    RUST_SPECIAL_BUILTINS = {
      "bool_cast"                   => "bool",
      "verify_wots"                 => "verifyWOTS",
      "verify_wots_plus"            => "verifyWOTSPlus",
      "verify_slh_dsa_sha2_128s"   => "verifySLHDSA_SHA2_128s",
      "verify_slh_dsa_sha2_128f"   => "verifySLHDSA_SHA2_128f",
      "verify_slh_dsa_sha2_192s"   => "verifySLHDSA_SHA2_192s",
      "verify_slh_dsa_sha2_192f"   => "verifySLHDSA_SHA2_192f",
      "verify_slh_dsa_sha2_256s"   => "verifySLHDSA_SHA2_256s",
      "verify_slh_dsa_sha2_256f"   => "verifySLHDSA_SHA2_256f",
      # NIST EC curves -- snake_case forms used in Rust contracts.
      "verify_ecdsa_p256"           => "verifyECDSA_P256",
      "verify_ecdsa_p384"           => "verifyECDSA_P384",
      "bin_2_num"                   => "bin2num",
      # The arbitrary-precision encoder spellings from packages/runar-rs.
      # Mapped here, BEFORE camelisation, so the answer does not depend on this
      # tier's snake_to_camel. Without them the typechecker answers "unknown
      # function" -- a TYPECHECK diagnostic, which --parse-only cannot see.
      # R-RustBigint.
      "bin2num_big"                 => "bin2num",
      "num2bin_big"                 => "num2bin",
      "int_2_str"                   => "int2str",
      "to_byte_string"              => "toByteString",
    }.freeze

    RUST_BUILTIN_MAP = {
      # Hashing
      "hash160" => "hash160", "hash256" => "hash256",
      "sha256" => "sha256", "ripemd160" => "ripemd160",
      # Signature verification
      "checkSig" => "checkSig", "checkMultiSig" => "checkMultiSig",
      "checkPreimage" => "checkPreimage", "verifyRabinSig" => "verifyRabinSig",
      # Post-quantum
      "verifyWOTS" => "verifyWOTS", "verifyWots" => "verifyWOTS",
      "verifyWOTSPlus" => "verifyWOTSPlus", "verifyWotsPlus" => "verifyWOTSPlus",
      "verifySlhDsaSha2128s" => "verifySLHDSA_SHA2_128s",
      "verifySlhdsaSha2128s" => "verifySLHDSA_SHA2_128s",
      "verifySlhDsaSha2128f" => "verifySLHDSA_SHA2_128f",
      "verifySlhdsaSha2128f" => "verifySLHDSA_SHA2_128f",
      "verifySlhDsaSha2192s" => "verifySLHDSA_SHA2_192s",
      "verifySlhdsaSha2192s" => "verifySLHDSA_SHA2_192s",
      "verifySlhDsaSha2192f" => "verifySLHDSA_SHA2_192f",
      "verifySlhdsaSha2192f" => "verifySLHDSA_SHA2_192f",
      "verifySlhDsaSha2256s" => "verifySLHDSA_SHA2_256s",
      "verifySlhdsaSha2256s" => "verifySLHDSA_SHA2_256s",
      "verifySlhDsaSha2256f" => "verifySLHDSA_SHA2_256f",
      "verifySlhdsaSha2256f" => "verifySLHDSA_SHA2_256f",
      # Byte operations
      "num2bin" => "num2bin", "num2Bin" => "num2bin",
      "bin2num" => "bin2num", "bin2Num" => "bin2num",
      "int2str" => "int2str", "int2Str" => "int2str",
      "reverseByteString" => "reverseBytes", "reverseBytes" => "reverseBytes",
      "toByteString" => "toByteString",
      "cat" => "cat", "substr" => "substr", "split" => "split",
      "left" => "left", "right" => "right",
      "len" => "len", "pack" => "pack", "unpack" => "unpack", "bool" => "bool",
      # Preimage extractors
      "extractVersion" => "extractVersion",
      "extractHashPrevouts" => "extractHashPrevouts",
      "extractHashSequence" => "extractHashSequence",
      "extractOutpoint" => "extractOutpoint",
      "extractScriptCode" => "extractScriptCode",
      "extractSequence" => "extractSequence",
      "extractSigHashType" => "extractSigHashType",
      "extractInputIndex" => "extractInputIndex",
      "extractOutputs" => "extractOutputs",
      "extractAmount" => "extractAmount",
      "extractLocktime" => "extractLocktime",
      "extractOutputHash" => "extractOutputHash",
      # Output construction
      "addOutput" => "addOutput", "addRawOutput" => "addRawOutput",
      "addDataOutput" => "addDataOutput",
      "getStateScript" => "getStateScript",
      # Math builtins
      "abs" => "abs", "min" => "min", "max" => "max", "within" => "within",
      "safediv" => "safediv", "safemod" => "safemod", "clamp" => "clamp",
      "sign" => "sign", "pow" => "pow", "mulDiv" => "mulDiv",
      "percentOf" => "percentOf", "sqrt" => "sqrt",
      "gcd" => "gcd", "divmod" => "divmod", "log2" => "log2",
      # EC builtins
      "ecAdd" => "ecAdd", "ecMul" => "ecMul", "ecMulGen" => "ecMulGen",
      "ecNegate" => "ecNegate", "ecOnCurve" => "ecOnCurve",
      "ecModReduce" => "ecModReduce",
      "ecEncodeCompressed" => "ecEncodeCompressed",
      "ecMakePoint" => "ecMakePoint",
      "ecPointX" => "ecPointX", "ecPointY" => "ecPointY",
      # SHA-256 partial
      "sha256Compress" => "sha256Compress", "sha256Finalize" => "sha256Finalize",
      # BLAKE3
      "blake3Compress" => "blake3Compress", "blake3Hash" => "blake3Hash",
    }.freeze

    RUST_TYPE_MAP = {
      "Bigint" => "bigint", "Int" => "bigint",
      # `BigintBig` is packages/runar-rs's num_bigint::BigInt, the wide half of
      # a pair whose narrow half (`Bigint` = i64) REFUSES what it cannot
      # represent. A different Rust runtime type, the same Script primitive:
      # reaching for it must not change one emitted byte. R-RustBigint.
      "BigintBig" => "bigint",
      "i64" => "bigint", "u64" => "bigint",
      "i128" => "bigint", "u128" => "bigint",
      "i256" => "bigint", "u256" => "bigint",
      "bigint" => "bigint",
      "Bool" => "boolean", "bool" => "boolean", "boolean" => "boolean",
      "ByteString" => "ByteString",
      "PubKey" => "PubKey", "Sig" => "Sig", "Sha256" => "Sha256", "Sha256Digest" => "Sha256",
      "Ripemd160" => "Ripemd160", "Addr" => "Addr",
      "SigHashPreimage" => "SigHashPreimage",
      "RabinSig" => "RabinSig", "RabinPubKey" => "RabinPubKey",
      "Point" => "Point",
    }.freeze

    def self.rust_snake_to_camel(name)
      # `-1` keeps trailing empty fields: without it `tmp_` split to ["tmp"]
      # and came back as `tmp_`, where the reference and the other five tiers
      # say `tmp` (F-017).
      parts = name.split("_", -1)
      return name if parts.length <= 1

      result = parts[0]
      parts[1..].each do |part|
        next if part.empty?

        result += part[0].upcase + part[1..]
      end
      result
    end

    def self.map_rust_builtin(name)
      return RUST_SPECIAL_BUILTINS[name] if RUST_SPECIAL_BUILTINS.key?(name)

      camel = rust_snake_to_camel(name)
      return RUST_BUILTIN_MAP[camel] if RUST_BUILTIN_MAP.key?(camel)

      camel
    end

    def self.map_rust_type(name)
      return RUST_TYPE_MAP[name] if RUST_TYPE_MAP.key?(name)

      name
    end

    def self.rust_parse_type_name(name)
      mapped = map_rust_type(name)
      if primitive_type?(mapped)
        return PrimitiveType.new(name: mapped)
      end

      CustomType.new(name: mapped)
    end

    # -----------------------------------------------------------------------
    # Tokenizer
    # -----------------------------------------------------------------------

    RUST_KEYWORDS = {
      "use"    => RustTokens::TOK_USE,
      "struct" => RustTokens::TOK_STRUCT,
      "impl"   => RustTokens::TOK_IMPL,
      "fn"     => RustTokens::TOK_FN,
      "pub"    => RustTokens::TOK_PUB,
      "let"    => RustTokens::TOK_LET,
      "mut"    => RustTokens::TOK_MUT,
      "if"     => RustTokens::TOK_IF,
      "else"   => RustTokens::TOK_ELSE,
      "for"    => RustTokens::TOK_FOR,
      "return" => RustTokens::TOK_RETURN,
      "in"     => RustTokens::TOK_IN,
      "true"   => RustTokens::TOK_TRUE,
      "false"  => RustTokens::TOK_FALSE,
      "self"   => RustTokens::TOK_SELF,
    }.freeze

    HEX_DIGITS_SET = "0123456789abcdefABCDEF"

    RUST_RAW_STRING_MESSAGE = 'raw string literals (r"...", br"...", cr"...) are not supported: write an ordinary string'

    def self.tokenize_rust(source, lex = [], file_name = "")
      tokens = []
      n = source.length
      pos = 0
      line = 1
      col = 0

      while pos < n
        ch = source[pos]

        # Whitespace
        if ch == " " || ch == "\t" || ch == "\r" || ch == "\n"
          if ch == "\n"
            line += 1
            col = 0
          else
            col += 1
          end
          pos += 1
          next
        end

        # Line comments (including ///)
        if ch == "/" && pos + 1 < n && source[pos + 1] == "/"
          while pos < n && source[pos] != "\n"
            pos += 1
          end
          next
        end

        # Block comments /* ... */. F-0183: they nest, as in rustc: each `/*`
        # opens a level and each `*/` closes one, so a method commented out
        # around an inner comment stays commented out. A comment still open at
        # end of file is refused, never ended silently.
        if ch == "/" && pos + 1 < n && source[pos + 1] == "*"
          open_line = line
          open_col = col
          pos += 2
          col += 2
          depth = 1
          while depth > 0 && pos < n
            # N-406: a newline resets the column; it is not counted again.
            if source[pos] == "\n"
              line += 1
              col = 0
              pos += 1
              next
            end
            if pos + 1 < n && source[pos] == "/" && source[pos + 1] == "*"
              depth += 1
              pos += 2
              col += 2
              next
            end
            if pos + 1 < n && source[pos] == "*" && source[pos + 1] == "/"
              depth -= 1
              pos += 2
              col += 2
              next
            end
            pos += 1
            col += 1
          end
          lex << Frontend.lex_error(UNTERMINATED_BLOCK_COMMENT, file_name, open_line, open_col) if depth > 0
          next
        end

        l = line
        c = col

        # Two-character operators (check longer first)
        if pos + 1 < n
          two = source[pos, 2]
          two_kind = case two
                     when "::" then RustTokens::TOK_COLONCOLON
                     when "->" then RustTokens::TOK_ARROW
                     when "==" then RustTokens::TOK_EQEQ
                     when "!=" then RustTokens::TOK_BANGEQ
                     when "<=" then RustTokens::TOK_LTEQ
                     when ">=" then RustTokens::TOK_GTEQ
                     when "&&" then RustTokens::TOK_AMPAMP
                     when "||" then RustTokens::TOK_PIPEPIPE
                     when "+=" then RustTokens::TOK_PLUSEQ
                     when "-=" then RustTokens::TOK_MINUSEQ
                     when "*=" then RustTokens::TOK_STAREQ
                     when "/=" then RustTokens::TOK_SLASHEQ
                     when "%=" then RustTokens::TOK_PERCENTEQ
                     when "++" then RustTokens::TOK_PLUSPLUS
                     when "--" then RustTokens::TOK_MINUSMINUS
                     when "<<" then RustTokens::TOK_LSHIFT
                     when ">>" then RustTokens::TOK_RSHIFT
                     when ".." then RustTokens::TOK_DOTDOT
                     end

          if two_kind
            tokens << RustToken.new(kind: two_kind, value: two, line: l, col: c)
            pos += 2
            col += 2
            next
          end
        end

        # Single-character tokens
        single_kind = case ch
                      when "(" then RustTokens::TOK_LPAREN
                      when ")" then RustTokens::TOK_RPAREN
                      when "{" then RustTokens::TOK_LBRACE
                      when "}" then RustTokens::TOK_RBRACE
                      when "[" then RustTokens::TOK_LBRACKET
                      when "]" then RustTokens::TOK_RBRACKET
                      when ";" then RustTokens::TOK_SEMI
                      when "," then RustTokens::TOK_COMMA
                      when "." then RustTokens::TOK_DOT
                      when ":" then RustTokens::TOK_COLON
                      when "+" then RustTokens::TOK_PLUS
                      when "-" then RustTokens::TOK_MINUS
                      when "*" then RustTokens::TOK_STAR
                      when "/" then RustTokens::TOK_SLASH
                      when "%" then RustTokens::TOK_PERCENT
                      when "<" then RustTokens::TOK_LT
                      when ">" then RustTokens::TOK_GT
                      when "&" then RustTokens::TOK_AMP
                      when "|" then RustTokens::TOK_PIPE
                      when "^" then RustTokens::TOK_CARET
                      when "~" then RustTokens::TOK_TILDE
                      when "!" then RustTokens::TOK_BANG
                      when "=" then RustTokens::TOK_EQ
                      when "#" then RustTokens::TOK_HASH
                      end

        if single_kind
          tokens << RustToken.new(kind: single_kind, value: ch, line: l, col: c)
          pos += 1
          col += 1
          next
        end

        # String literal
        if ch == '"'
          pos += 1
          col += 1
          val = +""
          while pos < n && source[pos] != '"'
            if source[pos] == "\\"
              pos += 1
              col += 1
              val << source[pos] if pos < n
            else
              val << source[pos]
            end
            # N-406: a newline inside the literal advances the line, as TS.
            if source[pos] == "\n"
              line += 1
              col = 0
            else
              col += 1
            end
            pos += 1
          end
          # F-011: Rust strings may span lines, so only end of file leaves
          # one unterminated.
          if pos < n
            pos += 1 # closing quote
          else
            lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, l, c)
          end
          col += 1
          tokens << RustToken.new(kind: RustTokens::TOK_STRING, value: val, line: l, col: c)
          next
        end

        # Hex literal: 0x...
        # (lowercase x only, as the TS reference: `0X` is an invalid integer)
        if ch == "0" && pos + 1 < n && source[pos + 1] == "x"
          pos += 2
          col += 2
          start = pos
          while pos < n && HEX_DIGITS_SET.include?(source[pos])
            pos += 1
            col += 1
          end
          val = source[start...pos]
          tokens << RustToken.new(kind: RustTokens::TOK_HEXSTRING, value: val, line: l, col: c)
          next
        end

        # Number (F-026): the whole glued [0-9A-Za-z_] run is one Rust integer
        # literal (a lowercase `0x` was taken above as a ByteString).
        if ch >= "0" && ch <= "9"
          stop, val, lit, raw = IntLiteral.lex_number("rs", source, pos, lex, file_name, l, c)
          col += stop - pos
          pos = stop
          tokens << RustToken.new(kind: RustTokens::TOK_NUMBER, value: val, line: l, col: c, raw: raw, neg_only: lit&.neg_only || false)
          next
        end

        # Identifier / keyword
        if (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch == "_"
          start = pos
          while pos < n && ((source[pos] >= "a" && source[pos] <= "z") ||
                            (source[pos] >= "A" && source[pos] <= "Z") ||
                            (source[pos] >= "0" && source[pos] <= "9") ||
                            source[pos] == "_")
            pos += 1
            col += 1
          end
          word = source[start...pos]

          # Check for assert!/assert_eq! macros
          if (word == "assert" || word == "assert_eq") && pos < n && source[pos] == "!"
            pos += 1
            col += 1
            tokens << RustToken.new(kind: RustTokens::TOK_ASSERT_MACRO, value: "#{word}!", line: l, col: c)
            next
          end

          # X-0052: a raw string has no escapes, so read as an ordinary string
          # `r"\"` ran on and the text of the next string became code.
          if %w[r br cr].include?(word)
            q = pos
            q += 1 while q < n && source[q] == "#"
            lex << Frontend.lex_error(RUST_RAW_STRING_MESSAGE, file_name, l, c) if q < n && source[q] == '"'
          end

          kw_kind = RUST_KEYWORDS[word]
          if kw_kind
            tokens << RustToken.new(kind: kw_kind, value: word, line: l, col: c)
          else
            tokens << RustToken.new(kind: RustTokens::TOK_IDENT, value: word, line: l, col: c)
          end
          next
        end

        # Unrecognized character — reject it rather than dropping it
        # silently (matches the TS reference's tokenize() in
        # 01-parse-rust.ts, which pushes the same "Unexpected character"
        # diagnostic instead of skipping the byte).
        lex << Frontend.lex_error("Unexpected character '#{ch}'", file_name, l, c)
        pos += 1
        col += 1
      end

      tokens << RustToken.new(kind: RustTokens::TOK_EOF, value: "", line: line, col: col)
      tokens
    end

    # -----------------------------------------------------------------------
    # Parser
    # -----------------------------------------------------------------------

    class RustParser
      include InputLimits::NestingCounter

      include RustTokens

      INT64_MAX = 9_223_372_036_854_775_807
      INT64_MIN = -9_223_372_036_854_775_808

      def initialize(file_name)
        @file_name = file_name
        @tokens = []
        @pos = 0
        @errors = []
        @contract_name = ""
        @contract_loc = nil
      end

      attr_accessor :tokens, :pos, :errors

      # F-017: (source spelling, Rúnar name) of every declared identifier.
      attr_reader :declared

      # Convert a DECLARED identifier and record it for the F-017 collision
      # rule (see identifier_collision.rb).
      def declare(raw)
        name = Frontend.rust_snake_to_camel(raw)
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

        RustToken.new(kind: TOK_EOF, value: "", line: 0, col: 0)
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

      def peek_next
        return @tokens[@pos + 1] if @pos + 1 < @tokens.length

        RustToken.new(kind: TOK_EOF, value: "", line: 0, col: 0)
      end

      # -- Top-level parsing ------------------------------------------------

      def parse_contract
        # Skip use declarations
        skip_use_decls

        parent_class = "SmartContract"
        properties = []
        methods = []
        # X-0052: the type each impl block names, checked once the contract is known.
        impl_types = []
        depth = 0 # open brackets of the items being skipped
        outside_function = false

        until check(TOK_EOF)
          # Attributes at top level
          if check(TOK_HASH)
            attr_start = @pos
            attr = parse_attribute
            if @attr_text == "runar::contract" || @attr_text == "runar::stateful_contract" ||
               @attr_text == "runar::unsafe_contract"
              # X-0052: exactly one contract struct, at the top level.
              if @contract_name && !@contract_name.empty?
                @errors << Diagnostic.new(message: SECOND_CONTRACT_MESSAGE, severity: Severity::ERROR, loc: loc)
              end
              unless depth.zero?
                @errors << Diagnostic.new(message: NESTED_CONTRACT_MESSAGE, severity: Severity::ERROR, loc: loc)
              end
              # Optional pub before struct
              advance if check(TOK_PUB)
              if check(TOK_STRUCT)
                result = parse_struct_decl
                if result
                  @contract_name = result[:name]
                  @contract_loc = result[:struct_loc]
                  parent_class = result[:parent_class]
                  properties = result[:properties]
                  # The attribute is authoritative for the explicit
                  # stateful / unsafe spellings; structural inference
                  # only kicks in for the plain `#[runar::contract]`.
                  parent_class = "StatefulSmartContract" if attr == "runar::stateful_contract"
                  parent_class = "UnsafeSmartContract" if attr == "runar::unsafe_contract"
                  # D10: tx_preimage is the implicit preimage of a STATEFUL
                  # contract, checked at every public method's entry. A
                  # contract that resolves to stateless never checks it.
                  if result[:tx_preimage_loc] && parent_class != "StatefulSmartContract"
                    @errors << Diagnostic.new(message: STATELESS_TX_PREIMAGE_MESSAGE,
                                              severity: Severity::ERROR, loc: result[:tx_preimage_loc])
                  end
                end
              end
              next
            end
            if attr.start_with?("runar::methods")
              add_error("#[runar::methods] is no longer supported -- write a bare 'impl ContractName { ... }' block instead")
              next
            end
            # X-0052: conditional compilation decides what is in the contract.
            cfg = cfg_kind(attr_start)
            if cfg == :test
              skip_test_only_item
            elsif cfg == :other && depth.zero?
              @errors << Diagnostic.new(message: UNSUPPORTED_CFG_MESSAGE, severity: Severity::ERROR, loc: loc)
            end
            # Other attributes -- skip
            next
          end

          # N-503: a struct without #[runar::contract] (or the stateful / unsafe
          # spellings) is not a contract; it falls through to the token skip
          # below, like every other tier.

          if check(TOK_IMPL)
            unless depth.zero?
              @errors << Diagnostic.new(message: NESTED_IMPL_MESSAGE, severity: Severity::ERROR, loc: loc)
              advance
              next
            end
            impl_types << [peek_next.value, loc] if peek_next.kind == TOK_IDENT
            impl_methods = parse_impl_block
            methods.concat(impl_methods)
            next
          end

          case peek.kind
          when TOK_LPAREN, TOK_LBRACKET, TOK_LBRACE then depth += 1
          when TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE
            if depth.zero?
              @errors << Frontend.lex_error(OUTSIDE_CONTRACT, @file_name, peek.line, peek.col)
            else
              depth -= 1
            end
          when TOK_FN, TOK_SELF
            # F-0424: a method here is lost. `self` catches one whose `fn` is misspelled.
            if check(TOK_FN) || !outside_function
              outside_function = true
              @errors << Frontend.lex_error(RUST_OUTSIDE_FUNCTION, @file_name, peek.line, peek.col)
            end
          end
          # Skip unknown top-level tokens
          advance
        end

        # N-225: no `#[runar::contract]` struct means there is no contract to
        # compile. Refuse it like Go/Rust/Zig (nil contract + one error)
        # instead of silently building an empty "UnnamedContract" placeholder.
        if @contract_name.empty?
          add_error("no Rúnar contract struct found in Rust source")
          return nil
        end

        impl_types.each do |name, impl_loc|
          next if name == @contract_name

          @errors << Diagnostic.new(
            message: "impl block for '#{name}' is not allowed in a contract file: only the contract struct " \
                     "'#{@contract_name}' may have impl blocks; move it to another file",
            severity: Severity::ERROR, loc: impl_loc
          )
        end

        # Process init() method: extract property initializers
        final_methods = []
        methods.each do |m|
          if m.name == "init" && m.params.empty?
            # N-093: init() is not a spending entry point, so a #[sighash] on
            # it would be dropped with the method.
            unless m.sighash_type.nil?
              @errors << Diagnostic.new(message: SighashDirective.lost_directive_message("@sighash"),
                                        severity: Severity::ERROR, loc: m.source_location)
            end
            m.body.each do |stmt|
              applied = false
              if stmt.is_a?(AssignmentStmt) && stmt.target.is_a?(PropertyAccessExpr)
                prop_name = stmt.target.property
                properties.each_with_index do |p, i|
                  if p.name == prop_name
                    properties[i] = PropertyNode.new(
                      name: p.name, type: p.type, readonly: p.readonly,
                      initializer: stmt.value, source_location: p.source_location,
                      synthetic_array_chain: p.synthetic_array_chain, embed_always: p.embed_always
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
        default_loc = @contract_loc
        uninit_props = properties.reject { |p| p.initializer }

        ctor_params = uninit_props.map { |p| ParamNode.new(name: p.name, type: p.type) }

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
          params: ctor_params,
          body: [super_call] + assignments,
          visibility: "public",
          source_location: default_loc
        )

        ContractNode.new(
          name: @contract_name.empty? ? "UnnamedContract" : @contract_name,
          parent_class: parent_class,
          properties: properties,
          constructor: constructor,
          methods: final_methods,
          source_file: @file_name
        )
      end

      # -- Use declaration skipping ------------------------------------------

      def skip_use_decls
        while check(TOK_USE)
          until check(TOK_SEMI) || check(TOK_EOF)
            advance
          end
          advance if check(TOK_SEMI)
        end
      end

      # -- Which impl blocks may hold contract methods (X-0052) ---------------

      NESTED_IMPL_MESSAGE = "impl block inside another item (module, function or macro): a contract's impl blocks must be at the top level of the file"
      SECOND_CONTRACT_MESSAGE = 'more than one contract struct in the file: a contract file holds exactly one contract struct'
      NESTED_CONTRACT_MESSAGE = 'contract struct inside another item (module, function or macro): the contract struct must be at the top level of the file'
      # F-0425: an attribute the parser does not know is refused, not dropped. A
      # misspelled #[readonly] made the field mutable state, and with it the
      # contract a stateful one; a misspelled #[sighash(...)] lost the sighash
      # type.
      UNSUPPORTED_FIELD_ATTR = "unsupported attribute #[%s] on a contract field (expected readonly or embed_always)"
      UNSUPPORTED_METHOD_ATTR = "unsupported attribute #[%s] on a contract method (expected sighash)"
      UNSUPPORTED_CFG_MESSAGE = 'conditional compilation (cfg, cfg_attr) is not supported here: only #[cfg(test)] is, and the item under it is not part of the contract'

      # X-0052: classify the attribute just parsed, whose `#` token is at
      # `start`: exactly `cfg(test)`, another `cfg` / `cfg_attr`, or neither.
      # Tokens other than names, parentheses and `::` do not count, as in the
      # native tiers' attribute text. `r#cfg` is the same attribute as `cfg`.
      def cfg_kind(start)
        toks = @tokens[(start + 2)...(@pos - 1)] || []
        text = toks.select { |t| [TOK_IDENT, TOK_LPAREN, TOK_RPAREN, TOK_COLONCOLON].include?(t.kind) }.map(&:value).join
        return :test if text == "cfg(test)"

        :other if text.match?(/\Ar?cfg(_attr)?\(/)
      end

      # X-0052: skip the item under `#[cfg(test)]`. rustc leaves it out of the
      # contract, so its impl blocks and functions are not contract methods.
      # `const`, `static`, `use` and `type` items end at their `;`: a `}` at
      # depth 0 can close a block operand (`{1} + {2}`). Any other item also
      # ends at the `}` of its body.
      def skip_test_only_item
        start_loc = loc
        depth = 0
        item = :unknown # then :const, :semi or :block
        until check(TOK_EOF)
          kind = peek.kind
          value = peek.value
          if depth.zero? && item == :const
            item = %w[fn unsafe async extern].include?(value) ? :block : :semi
          elsif depth.zero? && item == :unknown && ![TOK_HASH, TOK_LBRACKET, TOK_LPAREN, TOK_PUB].include?(kind)
            item = if value == "const" then :const
                   elsif %w[static use type].include?(value) then :semi
                   else :block
                   end
          end
          case kind
          when TOK_LPAREN, TOK_LBRACKET, TOK_LBRACE
            depth += 1
          when TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE
            return if depth.zero? # the enclosing block ends

            depth -= 1
          end
          advance
          next unless depth.zero?

          return if kind == TOK_SEMI || (kind == TOK_RBRACE && item != :semi)
        end
        @errors << Diagnostic.new(message: 'unterminated #[cfg(test)] item', severity: Severity::ERROR, loc: start_loc)
      end

      # -- Attribute parsing: #[...] -> string content -----------------------

      # N-093: classify a field/method attribute as one of the two directives.
      # `#[embed_always]` and `#[sighash(FLAGS)]` (optionally
      # `runar::`-qualified) are the native spellings of `@embedAlways` /
      # `@sighash`. For `sighash`, +:flags+ is the `|`-joined identifier list,
      # or nil when the parentheses are missing or hold any other token. Every
      # other attribute is returned as +:other+ with its compact text, exactly
      # as before.
      def parse_directive_attribute
        attr_loc = loc
        start = @pos
        content = parse_attribute
        toks = @tokens[(start + 2)...(@pos - 1)] || [] # inside `#[` ... `]`
        i = 0
        if toks[0]&.kind == TOK_IDENT && toks[0].value == "runar" && toks[1]&.kind == TOK_COLONCOLON
          i = 2
        end
        name = toks[i]&.kind == TOK_IDENT ? toks[i].value : ""
        rest = toks[(i + 1)..] || []
        return { kind: :embed_always, loc: attr_loc } if name == "embed_always" && rest.empty?

        if name == "sighash"
          inner = rest[1...-1] || []
          ok = rest.length >= 2 && rest[0].kind == TOK_LPAREN && rest[-1].kind == TOK_RPAREN &&
               inner.all? { |t| t.kind == TOK_IDENT || t.kind == TOK_PIPE }
          return { kind: :sighash, flags: ok ? inner.map(&:value).join : nil, loc: attr_loc }
        end
        { kind: :other, content: content }
      end

      # The text of the attribute parsed last, for the exact comparison with a
      # known attribute and for messages: names, `::` and parentheses, cut off
      # with ` ...` at anything else. The compact text skips the rest, so
      # `#[readonly = false]` read as `#[readonly]` (F-0425).
      def set_attr_text(toks)
        @attr_text = +""
        toks.each_with_index do |t, i|
          known = [TOK_IDENT, TOK_COLONCOLON, TOK_LPAREN, TOK_RPAREN].include?(t.kind)
          if !known || (i.positive? && t.kind == TOK_IDENT && toks[i - 1].kind == TOK_IDENT)
            @attr_text << (@attr_text.empty? ? "..." : " ...")
            return
          end
          @attr_text << t.value
        end
      end

      def parse_attribute
        start = @pos + 2 # after `#[`
        expect(TOK_HASH)
        expect(TOK_LBRACKET)
        content = +""
        depth = 1
        while depth > 0 && !check(TOK_EOF)
          if check(TOK_LBRACKET)
            depth += 1
          end
          if check(TOK_RBRACKET)
            depth -= 1
            break if depth == 0
          end
          content << peek.value
          advance
        end
        set_attr_text(@tokens[start...@pos] || [])
        expect(TOK_RBRACKET)
        content
      end

      # -- Struct declaration ------------------------------------------------

      def parse_struct_decl
        struct_loc = loc
        expect(TOK_STRUCT)
        name_tok = expect(TOK_IDENT)
        name = name_tok.value
        expect(TOK_LBRACE)

        properties = []
        has_mutable_field = false
        tx_preimage_loc = nil

        while !check(TOK_RBRACE) && !check(TOK_EOF)
          prop_loc = loc
          is_readonly = false
          embed_always = false

          # Field attributes, any number and order: #[readonly], and N-093's
          # #[embed_always] (the native spelling of `@embedAlways`). A
          # #[sighash(...)] here annotates nothing and is refused.
          while check(TOK_HASH)
            attr_start = @pos
            attr = parse_directive_attribute
            case attr[:kind]
            when :embed_always
              embed_always = true
            when :sighash
              @errors << Diagnostic.new(message: SighashDirective.lost_directive_message("@sighash"),
                                        severity: Severity::ERROR, loc: attr[:loc])
            else
              if @attr_text == "readonly"
                is_readonly = true
              elsif cfg_kind(attr_start)
                @errors << Diagnostic.new(message: UNSUPPORTED_CFG_MESSAGE, severity: Severity::ERROR, loc: loc)
              else
                @errors << Diagnostic.new(message: format(UNSUPPORTED_FIELD_ATTR, @attr_text),
                                          severity: Severity::ERROR, loc: loc)
              end
            end
          end

          # Skip optional pub
          advance if check(TOK_PUB)

          # Field name
          field_name_raw = expect(TOK_IDENT).value
          field_name = declare(field_name_raw)

          # Colon + type
          expect(TOK_COLON)
          prop_type = parse_rust_type

          # Skip txPreimage (implicit in stateful contracts). D10: it does not
          # make the contract stateful either; parse refuses it if the
          # contract resolves to stateless.
          if field_name == "txPreimage"
            tx_preimage_loc = prop_loc
            match_tok(TOK_COMMA)
            next
          end

          has_mutable_field = true unless is_readonly

          properties << PropertyNode.new(
            name: field_name,
            type: prop_type,
            readonly: is_readonly,
            embed_always: embed_always,
            source_location: prop_loc
          )

          match_tok(TOK_COMMA)
        end
        expect(TOK_RBRACE)

        parent_class = has_mutable_field ? "StatefulSmartContract" : "SmartContract"

        { name: name, parent_class: parent_class, properties: properties, struct_loc: struct_loc,
          tx_preimage_loc: tx_preimage_loc }
      end

      # -- Type parsing ------------------------------------------------------

      def parse_rust_type
        # Handle reference types: &Type, &mut Type
        if check(TOK_AMP)
          advance
          advance if check(TOK_MUT)
          return nested { parse_rust_type }
        end

        # Handle array types: [Type; N]
        if check(TOK_LBRACKET)
          advance
          element = nested { parse_rust_type }
          expect(TOK_SEMI)
          length_tok = expect(TOK_NUMBER)
          length = begin
            Integer(length_tok.value, 10)
          rescue ArgumentError
            0
          end
          expect(TOK_RBRACKET)
          return FixedArrayType.new(element: element, length: length)
        end

        if check(TOK_IDENT) || check(TOK_SELF)
          type_name = advance.value
          mapped = Frontend.map_rust_type(type_name)
          return Frontend.rust_parse_type_name(mapped)
        end

        # bool keyword mapped to token
        if check(TOK_TRUE) || check(TOK_FALSE)
          advance
          return PrimitiveType.new(name: "boolean")
        end

        # Fallback
        advance
        CustomType.new(name: "unknown")
      end

      # -- Impl block -------------------------------------------------------

      def parse_impl_block
        expect(TOK_IMPL)
        # Skip struct name
        advance if check(TOK_IDENT)
        expect(TOK_LBRACE)

        methods = []
        reported = false # one error for a run of unexpected tokens
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          # N-093: #[sighash(FLAGS)] is the native spelling of `@sighash`;
          # #[embed_always] on a method annotates nothing and is refused.
          sighash_specs = []
          unknown = []
          test_only = false
          while check(TOK_HASH)
            attr_start = @pos
            attr = parse_directive_attribute
            cfg = cfg_kind(attr_start)
            case attr[:kind]
            when :sighash
              sighash_specs << attr[:flags]
            when :embed_always
              @errors << Diagnostic.new(message: SighashDirective.lost_directive_message("@embedAlways"),
                                        severity: Severity::ERROR, loc: attr[:loc])
            else
              if @attr_text == "public"
                add_error("#[public] is no longer supported -- use 'pub fn' for public methods")
              elsif cfg == :test
                test_only = true
              elsif cfg == :other
                @errors << Diagnostic.new(message: UNSUPPORTED_CFG_MESSAGE, severity: Severity::ERROR, loc: loc)
              else
                unknown << Diagnostic.new(message: format(UNSUPPORTED_METHOD_ATTR, @attr_text),
                                          severity: Severity::ERROR, loc: loc)
              end
            end
          end
          if test_only
            skip_test_only_item
            next
          end
          @errors.concat(unknown)

          # `pub fn` = public spending entry point, `fn` = private helper
          is_public = false
          if check(TOK_PUB)
            is_public = true
            advance
          end

          if check(TOK_FN)
            method = parse_fn_decl(is_public)
            if method
              sighash = SighashDirective.resolve_native_sighash(method.name, is_public, sighash_specs)
              if sighash && sighash[:error]
                @errors << Diagnostic.new(message: sighash[:error], severity: Severity::ERROR,
                                          loc: method.source_location)
              elsif sighash
                method.sighash_type = sighash[:value]
              end
              methods << method
            end
          else
            sighash_specs.each do
              @errors << Diagnostic.new(message: SighashDirective.lost_directive_message("@sighash"),
                                        severity: Severity::ERROR, loc: loc)
            end
            add_error("expected 'fn' in an impl block") unless reported
            reported = true
            advance
          end
        end
        expect(TOK_RBRACE)

        methods
      end

      # -- Function/method declaration ---------------------------------------

      def parse_fn_decl(is_public)
        location = loc
        expect(TOK_FN)

        raw_name = expect(TOK_IDENT).value
        name = declare(raw_name)

        expect(TOK_LPAREN)
        params = []
        has_self = false

        while !check(TOK_RPAREN) && !check(TOK_EOF)
          # Handle &self, &mut self, self
          if check(TOK_AMP)
            advance
            advance if check(TOK_MUT)
            if check(TOK_SELF)
              has_self = true
              advance
              match_tok(TOK_COMMA)
              next
            end
          end
          if check(TOK_SELF)
            has_self = true
            advance
            match_tok(TOK_COMMA)
            next
          end
          if check(TOK_MUT) && peek_next.kind == TOK_SELF
            has_self = true
            advance # mut
            advance # self
            match_tok(TOK_COMMA)
            next
          end

          # Normal parameter: name: Type
          param_name_raw = expect(TOK_IDENT).value
          expect(TOK_COLON)
          param_type = parse_rust_type

          params << ParamNode.new(
            name: declare(param_name_raw),
            type: param_type
          )

          match_tok(TOK_COMMA)
        end
        expect(TOK_RPAREN)

        # N-050: a `pub fn` without a self receiver is an associated (static)
        # function, not a contract method. A private one stays a helper (R9).
        if is_public && !has_self
          @errors << Diagnostic.new(message: Frontend.static_method_message(raw_name),
                                    severity: Severity::ERROR, loc: location)
        end

        # Optional return type: -> Type
        has_return_type = false
        declared_ret = nil
        if check(TOK_ARROW)
          advance
          # N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
          ret_type = parse_rust_type
          Frontend.reject_unknown_return_type(@errors, ret_type, raw_name, location, is_public)
          declared_ret = Frontend.declared_return_type(ret_type)
          has_return_type = true
        end

        # Body
        expect(TOK_LBRACE)
        body = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          stmt = parse_statement
          body << stmt if stmt
        end
        expect(TOK_RBRACE)

        # Rust implicit returns: convert last expression_statement to return
        # (N-511: also through the arms of a trailing if/else.)
        TailReturn.promote(body) if has_return_type

        visibility = is_public ? "public" : "private"

        MethodNode.new(
          name: name,
          params: params,
          body: body,
          visibility: visibility,
          source_location: location,
          return_type: declared_ret
        )
      end

      # -- Statement parsing -------------------------------------------------

      def parse_statement
        nested { parse_statement_inner }
      end

      def parse_statement_inner
        location = loc

        # return [expr];
        if check(TOK_RETURN)
          advance
          value = nil
          if !check(TOK_SEMI) && !check(TOK_RBRACE)
            value = parse_expression
          end
          match_tok(TOK_SEMI)
          return ReturnStmt.new(value: value, source_location: location)
        end

        # if statement
        if check(TOK_IF)
          return parse_if_statement(location)
        end

        # for statement
        if check(TOK_FOR)
          return parse_for_statement(location)
        end

        # let [mut] name [: type] = expr;
        if check(TOK_LET)
          advance
          is_mutable = false
          if check(TOK_MUT)
            advance
            is_mutable = true
          end
          var_name = declare(expect(TOK_IDENT).value)
          var_type = nil
          if check(TOK_COLON)
            advance
            var_type = parse_rust_type
          end
          expect(TOK_EQ)
          init = parse_expression
          match_tok(TOK_SEMI)
          return VariableDeclStmt.new(
            name: var_name, type: var_type, mutable: is_mutable,
            init: init, source_location: location
          )
        end

        # assert!(expr)
        if check(TOK_ASSERT_MACRO)
          tok = advance
          expect(TOK_LPAREN)
          if tok.value == "assert_eq!"
            left = parse_expression
            expect(TOK_COMMA)
            right = parse_expression
            expect(TOK_RPAREN)
            match_tok(TOK_SEMI)
            cond = BinaryExpr.new(op: "===", left: left, right: right)
            return ExpressionStmt.new(
              expr: CallExpr.new(callee: Identifier.new(name: "assert"), args: [cond]),
              source_location: location
            )
          else
            expr = parse_expression
            expect(TOK_RPAREN)
            match_tok(TOK_SEMI)
            return ExpressionStmt.new(
              expr: CallExpr.new(callee: Identifier.new(name: "assert"), args: [expr]),
              source_location: location
            )
          end
        end

        # runar::assert(expr) — identifier that starts with runar prefix
        if check(TOK_IDENT) && peek.value == "runar" && peek_next.kind == TOK_COLONCOLON
          advance # runar
          advance # ::
          fn_name = advance.value # assert or other
          if fn_name == "assert" && check(TOK_LPAREN)
            expect(TOK_LPAREN)
            expr = parse_expression
            expect(TOK_RPAREN)
            match_tok(TOK_SEMI)
            return ExpressionStmt.new(
              expr: CallExpr.new(callee: Identifier.new(name: "assert"), args: [expr]),
              source_location: location
            )
          end
          # Other runar:: function — treat as expression
          @pos -= 1 # back up to handle in expression parsing
        end

        # Expression statement
        expr = parse_expression

        # Assignment: expr = expr
        if check(TOK_EQ)
          advance
          value = parse_expression
          match_tok(TOK_SEMI)
          return AssignmentStmt.new(target: expr, value: value, source_location: location)
        end

        # Compound assignments: +=, -=, *=, /=, %=
        compound_ops = {
          TOK_PLUSEQ    => "+",
          TOK_MINUSEQ   => "-",
          TOK_STAREQ    => "*",
          TOK_SLASHEQ   => "/",
          TOK_PERCENTEQ => "%",
        }
        compound_ops.each do |kind, bin_op|
          if match_tok(kind)
            right = parse_expression
            match_tok(TOK_SEMI)
            value = BinaryExpr.new(op: bin_op, left: expr, right: right)
            return AssignmentStmt.new(target: expr, value: value, source_location: location)
          end
        end

        # Postfix ++/--
        if match_tok(TOK_PLUSPLUS)
          match_tok(TOK_SEMI)
          return ExpressionStmt.new(
            expr: IncrementExpr.new(operand: expr, prefix: false),
            source_location: location
          )
        end
        if match_tok(TOK_MINUSMINUS)
          match_tok(TOK_SEMI)
          return ExpressionStmt.new(
            expr: DecrementExpr.new(operand: expr, prefix: false),
            source_location: location
          )
        end

        match_tok(TOK_SEMI)
        ExpressionStmt.new(expr: expr, source_location: location)
      end

      def parse_if_statement(location)
        expect(TOK_IF)
        condition = parse_expression
        expect(TOK_LBRACE)
        then_block = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          stmt = parse_statement
          then_block << stmt if stmt
        end
        expect(TOK_RBRACE)

        else_block = nil
        if check(TOK_ELSE)
          advance
          if check(TOK_IF)
            else_block = [nested { parse_if_statement(loc) }]
          else
            expect(TOK_LBRACE)
            else_block = []
            while !check(TOK_RBRACE) && !check(TOK_EOF)
              stmt = parse_statement
              else_block << stmt if stmt
            end
            expect(TOK_RBRACE)
          end
        end

        IfStmt.new(
          condition: condition,
          then: then_block,
          else_: else_block || [],
          source_location: location
        )
      end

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
        expect(TOK_FOR)

        loop_var_raw = expect(TOK_IDENT).value
        loop_var = declare(loop_var_raw)

        expect(TOK_IN)

        # Two loop headers, both of them real Rust that iterates exactly these
        # values:
        #
        #   for i in a..b         -> a, a+1, ... b-1  (ascending)
        #   for i in (a..b).rev() -> b-1, b-2, ... a  (DESCENDING)
        #
        # +.rev()+ is what lets the Rust surface spell a countdown. A Rust
        # range only ever ascends -- +(5..2)+ is empty -- so +step = -1+ was
        # unreachable from this surface and no fixture could exercise it across
        # all nine. +Iterator::rev+ reverses the half-open range: the
        # descending loop starts at +b - 1+ and ends at +a+ INCLUSIVE, which is
        # why the guard below is +>=+ against +a+.
        has_paren = check(TOK_LPAREN)
        advance if has_paren

        range_start = parse_expression
        expect(TOK_DOTDOT)
        range_end = parse_expression

        descending = false
        if has_paren
          expect(TOK_RPAREN)
          expect(TOK_DOT)
          method_tok = advance
          unless method_tok.value == "rev"
            add_error("unsupported range method '.#{method_tok.value}()' in for loop -- only '.rev()' is supported")
          end
          expect(TOK_LPAREN)
          expect(TOK_RPAREN)
          descending = true
        end

        # +(a..b).rev()+ starts at +b - 1+. The unrolled loop model needs that
        # start as a compile-time literal -- it synthesizes iteration k as
        # +start + k*step+ -- so fold the subtraction here when +b+ is one, and
        # otherwise hand the un-foldable expression straight through so ANF
        # lowering raises its own "Cannot determine loop start" diagnostic
        # rather than this parser inventing a second wording for the same rule.
        if descending
          upper = literal_int_value(range_end)
          start_expr = upper.nil? ? range_end : BigIntLiteral.new(value: upper - 1)
          end_expr = range_start
        else
          start_expr = range_start
          end_expr = range_end
        end

        expect(TOK_LBRACE)
        body = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          stmt = parse_statement
          body << stmt if stmt
        end
        expect(TOK_RBRACE)

        init = VariableDeclStmt.new(
          name: loop_var, mutable: true, init: start_expr, source_location: location
        )
        condition = BinaryExpr.new(
          op: descending ? ">=" : "<",
          left: Identifier.new(name: loop_var),
          right: end_expr
        )
        update_expr =
          if descending
            DecrementExpr.new(operand: Identifier.new(name: loop_var), prefix: false)
          else
            IncrementExpr.new(operand: Identifier.new(name: loop_var), prefix: false)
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

      # -- Expression parsing ------------------------------------------------
      # Operator precedence (lowest to highest):
      #   ternary (condition ? a : b)  — not in Rust, but handle for completeness
      #   logical or (||)
      #   logical and (&&)
      #   bitwise or (|)
      #   bitwise xor (^)
      #   bitwise and (&)
      #   equality (== !=)
      #   comparison (< <= > >=)
      #   shift (<< >>)
      #   additive (+ -)
      #   multiplicative (* / %)
      #   unary (! - ~ &)
      #   postfix (. [] ())
      #   primary

      def parse_expression
        nested { parse_or }
      end

      def parse_or
        start = loc
        left = parse_and
        while match_tok(TOK_PIPEPIPE)
          right = parse_and
          left = BinaryExpr.new(op: "||", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_and
        start = loc
        left = parse_bitwise_or
        while match_tok(TOK_AMPAMP)
          right = parse_bitwise_or
          left = BinaryExpr.new(op: "&&", left: left, right: right, source_location: start)
        end
        left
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

      def parse_equality
        start = loc
        left = parse_comparison
        loop do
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
        loop do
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
        if match_tok(TOK_BANG)
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "!", operand: operand, source_location: op_loc)
        end
        if match_tok(TOK_MINUS)
          # F-026: a signed-suffix minimum (`128i8`) is legal under this minus,
          # through parentheses, as rustc's overflowing_literals lint.
          k = @pos
          k += 1 while k < @tokens.length && @tokens[k].kind == TOK_LPAREN
          opens = k - @pos
          if k < @tokens.length && @tokens[k].kind == TOK_NUMBER && @tokens[k].neg_only &&
             (1..opens).all? { |j| k + j < @tokens.length && @tokens[k + j].kind == TOK_RPAREN }
            @tokens[k].neg_only = false
          end
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "-", operand: operand, source_location: op_loc)
        end
        if match_tok(TOK_TILDE)
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "~", operand: operand, source_location: op_loc)
        end
        # Skip reference operator & in expression context
        if check(TOK_AMP) && (peek_next.kind == TOK_MUT || peek_next.kind == TOK_IDENT ||
                               peek_next.kind == TOK_SELF || peek_next.kind == TOK_LPAREN)
          # Check if this is & reference (not && which is already handled)
          advance
          advance if check(TOK_MUT)
          return nested { parse_unary }
        end
        # Prefix ++/--
        if match_tok(TOK_PLUSPLUS)
          operand = nested { parse_unary }
          return IncrementExpr.new(operand: operand, prefix: true)
        end
        if match_tok(TOK_MINUSMINUS)
          operand = nested { parse_unary }
          return DecrementExpr.new(operand: operand, prefix: true)
        end
        parse_postfix
      end

      def parse_postfix
        expr = parse_primary
        loop do
          # Member access: expr.name or expr.name(...)
          if match_tok(TOK_DOT)
            raw_prop = peek.value
            advance
            prop = Frontend.rust_snake_to_camel(raw_prop)

            # Strip .clone()
            if prop == "clone" && check(TOK_LPAREN)
              advance # (
              expect(TOK_RPAREN)
              next
            end

            # Check for method call
            if check(TOK_LPAREN)
              args = parse_call_args
              if expr.is_a?(Identifier) && expr.name == "self"
                # self.method(...) -> this.method(...)
                expr = CallExpr.new(
                  callee: MemberExpr.new(
                    object: Identifier.new(name: "this"),
                    property: prop
                  ),
                  args: args
                )
              else
                expr = CallExpr.new(
                  callee: MemberExpr.new(object: expr, property: prop),
                  args: args
                )
              end
            else
              # Property access
              if expr.is_a?(Identifier) && expr.name == "self"
                expr = PropertyAccessExpr.new(property: prop)
              else
                expr = MemberExpr.new(object: expr, property: prop)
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

          # Postfix ++/--
          elsif match_tok(TOK_PLUSPLUS)
            expr = IncrementExpr.new(operand: expr, prefix: false)
          elsif match_tok(TOK_MINUSMINUS)
            expr = DecrementExpr.new(operand: expr, prefix: false)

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
          # Strip leading & in arguments
          if check(TOK_AMP)
            advance
            advance if check(TOK_MUT)
          end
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
          @errors << Frontend.lex_error(IntLiteral.invalid_integer_literal("rs", tok.raw), @file_name, tok.line, tok.col) if tok.neg_only
          advance
          return parse_number(tok.value)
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

        # Boolean literals
        if tok.kind == TOK_TRUE
          advance
          return BoolLiteral.new(value: true)
        end
        if tok.kind == TOK_FALSE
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

        # Array literal: [expr, expr, ...]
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

        # self keyword
        if tok.kind == TOK_SELF
          advance
          return Identifier.new(name: "self")
        end

        # Identifier (possibly with runar:: prefix)
        if tok.kind == TOK_IDENT
          advance
          raw_name = tok.value

          # Handle runar:: prefix (e.g. runar::assert, runar::hash160)
          if raw_name == "runar" && check(TOK_COLONCOLON)
            advance # ::
            raw_name = advance.value
          end

          # Handle StructName { field: value, ... } — Self/struct literal in init
          if raw_name == "Self" || raw_name == @contract_name
            if check(TOK_LBRACE)
              # This is a struct literal used in init() — skip it, parse fields as dummy
              advance # {
              while !check(TOK_RBRACE) && !check(TOK_EOF)
                advance # field name or value
              end
              match_tok(TOK_RBRACE)
              return Identifier.new(name: raw_name)
            end
          end

          camel_name = Frontend.rust_snake_to_camel(raw_name)
          name = Frontend.map_rust_builtin(raw_name)
          # If the special builtin map didn't match, use the camel version
          name = RUST_BUILTIN_MAP[camel_name] || camel_name if name == camel_name && name != raw_name

          return Identifier.new(name: name, source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
        end

        # N-153: nothing in the .rs surface can start an expression with this
        # token. Refuse it, as the TS reference does. Silently returning 0 let
        # a bare block's `}` close the method and drop every statement after it.
        add_error("Unexpected token in expression: '#{tok.value}'")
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

    # Parse a Rust-syntax Runar contract (.runar.rs).
    #
    # @param source [String] the source code
    # @param file_name [String] the file name (used in diagnostics)
    # @return [ParseResult]
    def self.parse_rust(source, file_name)
      # F-011: run the parser below and keep its tokenizer's diagnostics.
      # DoS-bound size guard, enforced at every exported parser entry, not
      # just _parse_source. N-136.
      RunarCompiler::Frontend::InputLimits.assert_source_bytes_under_limit(source)
      # X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
      lone_cr = RunarCompiler::Frontend::InputLimits.lone_cr_guard_result(source)
      return lone_cr unless lone_cr.nil?

      lex = []
      Frontend.with_lex_errors(
        InputLimits.with_nesting_limit(file_name) { _parse_rust_tokens(source, file_name, lex) }, lex
      )
    end

    def self._parse_rust_tokens(source, file_name, lex)
      p = RustParser.new(file_name)
      p.tokens = tokenize_rust(source, lex, file_name)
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
