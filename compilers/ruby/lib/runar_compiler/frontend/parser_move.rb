# frozen_string_literal: true

# Move-style format parser (.runar.move) for the Runar compiler.
#
# Ported from packages/runar-compiler/src/passes/01-parse-move.ts.
# Hand-written tokenizer + recursive descent parser for Move-style syntax.

require "set"
require_relative "ast_nodes"
require_relative "tail_return"
require_relative "diagnostic"
require_relative "parse_result"
require_relative "identifier_collision"
require_relative "input_limits"
require_relative "loop_condition"
require_relative "sighash_directive"

module RunarCompiler
  module Frontend
    # -------------------------------------------------------------------
    # Move token type constants (namespaced to avoid collisions)
    # -------------------------------------------------------------------

    module MoveTokens
      TOK_EOF          = 0
      TOK_IDENT        = 1
      TOK_NUMBER       = 2
      TOK_HEXSTRING    = 3
      TOK_LBRACE       = 4
      TOK_RBRACE       = 5
      TOK_LPAREN       = 6
      TOK_RPAREN       = 7
      TOK_LBRACKET     = 8
      TOK_RBRACKET     = 9
      TOK_SEMICOLON    = 10
      TOK_COMMA        = 11
      TOK_DOT          = 12
      TOK_COLON        = 13
      TOK_COLONCOLON   = 14
      TOK_ARROW        = 15  # ->
      TOK_ASSIGN       = 16
      TOK_EQEQ         = 17  # ==
      TOK_NOTEQ        = 18  # !=
      TOK_LT           = 19
      TOK_LTEQ         = 20  # <=
      TOK_GT           = 21
      TOK_GTEQ         = 22  # >=
      TOK_PLUS         = 23
      TOK_MINUS        = 24
      TOK_STAR         = 25
      TOK_SLASH        = 26
      TOK_PERCENT      = 27
      TOK_BANG         = 28
      TOK_TILDE        = 29
      TOK_AMP          = 30
      TOK_PIPE         = 31
      TOK_CARET        = 32
      TOK_AMPAMP       = 33  # &&
      TOK_PIPEPIPE     = 34  # ||
      TOK_PLUSEQ       = 35  # +=
      TOK_MINUSEQ      = 36  # -=
      TOK_ASSERT_BANG  = 37  # assert!
      TOK_ASSERTEQ_BANG = 38 # assert_eq!
      TOK_SHL          = 39  # <<
      TOK_SHR          = 40  # >>
      # N-093: `#[` opens an attribute (`#[embed_always]`, `#[sighash(...)]`).
      TOK_HASH         = 41
    end

    # A single token produced by the Move tokenizer.
    MoveToken = Struct.new(:kind, :value, :line, :col, keyword_init: true)

    # -------------------------------------------------------------------
    # Move type mapping
    # -------------------------------------------------------------------

    MOVE_TYPE_MAP = {
      "u64"     => "bigint",
      "u128"    => "bigint",
      "u256"    => "bigint",
      "Int"     => "bigint",
      "Bigint"  => "bigint",
      "bool"    => "boolean",
      "Bool"    => "boolean",
      "vector"  => "ByteString",
      "Bytes"   => "ByteString",   # R-183: parity with the other six tiers
      "address" => "Addr",
    }.freeze

    # -------------------------------------------------------------------
    # snake_case to camelCase conversion
    # -------------------------------------------------------------------

    def self.move_snake_to_camel(name)
      # Split on `_` and capitalize the first character of every following
      # part, skipping empty parts — the shared R-113 rule, identical to
      # `snakeToCamelCore` (TS), `snakeToCamel` (Go/Zig/Java) and
      # `snake_to_camel` (Rust/Python) for this surface.
      #
      # The comment this replaces claimed the old `gsub(/_([a-z0-9])/)` form
      # mirrored the canonical TS Move parser. It did not: TS moved onto
      # `snakeToCamelCore` in the first R-113 sweep, and on a `.runar.move`
      # contract with a property `total_A` this tier ALONE emitted `total_A`
      # while the other six emitted `totalA`. Nothing preserves an
      # `_<uppercase>` boundary any more; builtins that need one (e.g.
      # `verifyECDSA_P256`) are anchored on the RAW token by
      # MOVE_ANCHORED_NAMES, consulted before this function.
      parts = name.split("_", -1)
      return name if parts.length <= 1

      parts[0] + parts[1..].reject(&:empty?).map { |part| part[0].upcase + part[1..] }.join
    end

    # -------------------------------------------------------------------
    # Move builtin name mapping
    # -------------------------------------------------------------------

    MOVE_BUILTIN_MAP = {
      # Hashing
      "hash160"  => "hash160",  "hash256"  => "hash256",
      "sha256"   => "sha256",   "ripemd160" => "ripemd160",
      # Signature verification
      "checkSig" => "checkSig", "checkMultiSig" => "checkMultiSig",
      "checkPreimage" => "checkPreimage", "verifyRabinSig" => "verifyRabinSig",
      # Post-quantum
      "verifyWOTS" => "verifyWOTS", "verifyWots" => "verifyWOTS",
      "verifyWOTSPlus" => "verifyWOTSPlus", "verifyWotsPlus" => "verifyWOTSPlus",
      "verifySlhdsaSha2128s" => "verifySLHDSA_SHA2_128s", "verifySlhDsaSha2128s" => "verifySLHDSA_SHA2_128s",
      "verifySlhdsaSha2128f" => "verifySLHDSA_SHA2_128f", "verifySlhDsaSha2128f" => "verifySLHDSA_SHA2_128f",
      "verifySlhdsaSha2192s" => "verifySLHDSA_SHA2_192s", "verifySlhDsaSha2192s" => "verifySLHDSA_SHA2_192s",
      "verifySlhdsaSha2192f" => "verifySLHDSA_SHA2_192f", "verifySlhDsaSha2192f" => "verifySLHDSA_SHA2_192f",
      "verifySlhdsaSha2256s" => "verifySLHDSA_SHA2_256s", "verifySlhDsaSha2256s" => "verifySLHDSA_SHA2_256s",
      "verifySlhdsaSha2256f" => "verifySLHDSA_SHA2_256f", "verifySlhDsaSha2256f" => "verifySLHDSA_SHA2_256f",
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
      # Math builtins
      "abs" => "abs", "min" => "min", "max" => "max", "within" => "within",
      "safediv" => "safediv", "safemod" => "safemod", "clamp" => "clamp", "sign" => "sign",
      "pow" => "pow", "mulDiv" => "mulDiv", "percentOf" => "percentOf", "sqrt" => "sqrt",
      "gcd" => "gcd", "divmod" => "divmod", "log2" => "log2",
      # EC builtins
      "ecAdd" => "ecAdd", "ecMul" => "ecMul", "ecMulGen" => "ecMulGen",
      "ecNegate" => "ecNegate", "ecOnCurve" => "ecOnCurve", "ecModReduce" => "ecModReduce",
      "ecEncodeCompressed" => "ecEncodeCompressed", "ecMakePoint" => "ecMakePoint",
      "ecPointX" => "ecPointX", "ecPointY" => "ecPointY",
      # SHA-256 partial
      "sha256Compress" => "sha256Compress", "sha256Finalize" => "sha256Finalize",
    }.freeze

    # R-113: builtin names carrying an underscore before a CAPITAL, matched on
    # the RAW token before any snake -> camel conversion. Mirrors +preserved+
    # in packages/runar-compiler/src/passes/01-parse-move.ts and the raw
    # spellings in Go's +moveBuiltinMap+.
    MOVE_ANCHORED_NAMES = {
      "verifyECDSA_P256"  => "verifyECDSA_P256",
      "verifyECDSA_P384"  => "verifyECDSA_P384",
      "verify_ecdsa_p256" => "verifyECDSA_P256",
      "verify_ecdsa_p384" => "verifyECDSA_P384",
    }.freeze

    def self.move_map_builtin(name)
      MOVE_BUILTIN_MAP[name] || name
    end

    # -------------------------------------------------------------------
    # Move type node helper
    # -------------------------------------------------------------------

    def self.move_map_type(name)
      if MOVE_TYPE_MAP.key?(name)
        return PrimitiveType.new(name: MOVE_TYPE_MAP[name])
      end

      camel = move_snake_to_camel(name)
      return PrimitiveType.new(name: camel) if primitive_type?(camel)
      return PrimitiveType.new(name: name) if primitive_type?(name)

      CustomType.new(name: camel)
    end

    # -------------------------------------------------------------------
    # Tokenizer
    # -------------------------------------------------------------------

    TWO_CHAR_OPS_MOVE = {
      "::" => MoveTokens::TOK_COLONCOLON,
      "->" => MoveTokens::TOK_ARROW,
      "==" => MoveTokens::TOK_EQEQ,
      "!=" => MoveTokens::TOK_NOTEQ,
      "<=" => MoveTokens::TOK_LTEQ,
      ">=" => MoveTokens::TOK_GTEQ,
      "&&" => MoveTokens::TOK_AMPAMP,
      "||" => MoveTokens::TOK_PIPEPIPE,
      "+=" => MoveTokens::TOK_PLUSEQ,
      "-=" => MoveTokens::TOK_MINUSEQ,
      "<<" => MoveTokens::TOK_SHL,
      ">>" => MoveTokens::TOK_SHR,
    }.freeze

    ONE_CHAR_OPS_MOVE = {
      "(" => MoveTokens::TOK_LPAREN,
      ")" => MoveTokens::TOK_RPAREN,
      "[" => MoveTokens::TOK_LBRACKET,
      "]" => MoveTokens::TOK_RBRACKET,
      "{" => MoveTokens::TOK_LBRACE,
      "}" => MoveTokens::TOK_RBRACE,
      "," => MoveTokens::TOK_COMMA,
      "." => MoveTokens::TOK_DOT,
      ":" => MoveTokens::TOK_COLON,
      ";" => MoveTokens::TOK_SEMICOLON,
      "=" => MoveTokens::TOK_ASSIGN,
      "<" => MoveTokens::TOK_LT,
      ">" => MoveTokens::TOK_GT,
      "+" => MoveTokens::TOK_PLUS,
      "-" => MoveTokens::TOK_MINUS,
      "*" => MoveTokens::TOK_STAR,
      "/" => MoveTokens::TOK_SLASH,
      "%" => MoveTokens::TOK_PERCENT,
      "!" => MoveTokens::TOK_BANG,
      "~" => MoveTokens::TOK_TILDE,
      "&" => MoveTokens::TOK_AMP,
      "|" => MoveTokens::TOK_PIPE,
      "^" => MoveTokens::TOK_CARET,
    }.freeze

    MOVE_KEYWORDS = %w[module use resource struct public fun let mut if else
                       loop while return true false has].to_set.freeze

    MOVE_HEX_CHARS = "0123456789abcdefABCDEF"

    def self.move_ident_start?(ch)
      (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch == "_"
    end

    def self.move_ident_part?(ch)
      move_ident_start?(ch) || (ch >= "0" && ch <= "9")
    end

    def self.tokenize_move(source, lex = [], file_name = "")
      tokens = []
      closing_quote_at = -1 # F-011, see the quoted-literal check below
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
          while i < n && source[i] != "\n" && source[i] != "\r"
            i += 1
          end
          next
        end

        # Multi-line comment /* ... */. F-0183: block comments nest, as in the
        # Move compiler: each `/*` opens a level and each `*/` closes one, so a
        # function commented out around an inner comment stays commented out.
        # A comment still open at end of file is refused.
        if ch == "/" && i + 1 < n && source[i + 1] == "*"
          open_line = line
          open_col = col
          i += 2
          col += 2
          depth = 1
          while depth > 0 && i < n
            if i + 1 < n && source[i] == "/" && source[i + 1] == "*"
              depth += 1
              i += 2
              col += 2
              next
            end
            if i + 1 < n && source[i] == "*" && source[i + 1] == "/"
              depth -= 1
              i += 2
              col += 2
              next
            end
            if source[i] == "\n"
              line += 1
              col = 0
            else
              col += 1
            end
            i += 1
          end
          lex << Frontend.lex_error(UNTERMINATED_BLOCK_COMMENT, file_name, open_line, open_col) if depth > 0
          next
        end

        start_col = col

        # N-093: `#[` opens an attribute. A `#` not followed by `[` stays an
        # unknown character below.
        if ch == "#" && i + 1 < n && source[i + 1] == "["
          tokens << MoveToken.new(kind: MoveTokens::TOK_HASH, value: "#", line: line, col: start_col)
          i += 1
          col += 1
          next
        end

        # Hex literal: 0x...
        # (lowercase x only, as the TS reference: `0X` is an invalid integer)
        if ch == "0" && i + 1 < n && source[i + 1] == "x"
          i += 2
          col += 2
          hex_start = i
          while i < n && MOVE_HEX_CHARS.include?(source[i])
            i += 1
            col += 1
          end
          tokens << MoveToken.new(kind: MoveTokens::TOK_HEXSTRING, value: source[hex_start...i], line: line, col: start_col)
          next
        end

        # Number (F-026): the whole glued [0-9A-Za-z_] run is one literal.
        if ch >= "0" && ch <= "9"
          stop, value, = IntLiteral.lex_number("move", source, i, lex, file_name, line, start_col)
          col += stop - i
          i = stop
          tokens << MoveToken.new(kind: MoveTokens::TOK_NUMBER, value: value, line: line, col: start_col)
          next
        end

        # Identifiers and keywords (including assert!/assert_eq!)
        if move_ident_start?(ch)
          id_start = i
          while i < n && move_ident_part?(source[i])
            i += 1
            col += 1
          end
          word = source[id_start...i]

          # Check for assert!/assert_eq!
          if (word == "assert" || word == "assert_eq") && i < n && source[i] == "!"
            word += "!"
            i += 1
            col += 1
            if word == "assert!"
              tokens << MoveToken.new(kind: MoveTokens::TOK_ASSERT_BANG, value: word, line: line, col: start_col)
            else
              tokens << MoveToken.new(kind: MoveTokens::TOK_ASSERTEQ_BANG, value: word, line: line, col: start_col)
            end
            next
          end

          tokens << MoveToken.new(kind: MoveTokens::TOK_IDENT, value: word, line: line, col: start_col)
          next
        end

        # Two-character operators
        if i + 1 < n
          two = source[i, 2]
          two_kind = TWO_CHAR_OPS_MOVE[two]
          unless two_kind.nil?
            tokens << MoveToken.new(kind: two_kind, value: two, line: line, col: start_col)
            i += 2
            col += 2
            next
          end
        end

        # Single-character operators
        one_kind = ONE_CHAR_OPS_MOVE[ch]
        unless one_kind.nil?
          tokens << MoveToken.new(kind: one_kind, value: ch, line: line, col: start_col)
          i += 1
          col += 1
          next
        end

        # F-011: this surface scans no quoted literal (the quote is skipped
        # below), but an unterminated one -- reaching a line break or end of
        # file -- gets the diagnostic every tier emits for it.
        if (ch == '"' || ch == "'") && i != closing_quote_at
          k = i + 1
          while k < n && source[k] != ch && source[k] != "\n" && source[k] != "\r"
            break if source[k] == "\\" && (k + 1 >= n || source[k + 1] == "\n" || source[k + 1] == "\r")

            k += 1 if source[k] == "\\"
            k += 1
          end
          if k < n && source[k] == ch
            closing_quote_at = k
            # N-019: this surface has no quoted literal; a terminated one is
            # refused as an unexpected character (as the TS reference).
            lex << Frontend.lex_error("Unexpected character '#{ch}'", file_name, line, start_col)
          else
            lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, line, start_col)
          end
        end

        # N-214: any other unrecognised character is refused, as the TS
        # reference does, rather than skipped: skipping compiled `a + § b` as
        # `a + b`. A quote was reported just above.
        unless ch == '"' || ch == "'"
          lex << Frontend.lex_error("Unexpected character '#{ch}'", file_name, line, start_col)
        end
        i += 1
        col += 1
      end

      tokens << MoveToken.new(kind: MoveTokens::TOK_EOF, value: "", line: line, col: col)
      tokens
    end

    # -------------------------------------------------------------------
    # Move parser
    # -------------------------------------------------------------------

    class MoveParser
      include InputLimits::NestingCounter

      include MoveTokens

      def initialize(file_name)
        @file_name = file_name
        @tokens = []
        @pos = 0
        @errors = []
      end

      attr_accessor :tokens, :pos, :errors

      # F-017: (source spelling, Rúnar name) of every declared identifier.
      attr_reader :declared

      # Convert a DECLARED identifier and record it for the F-017 collision
      # rule (see identifier_collision.rb).
      def declare(raw)
        name = Frontend.move_snake_to_camel(raw)
        (@declared ||= []) << [raw, name]
        name
      end

      # -- Token helpers --------------------------------------------------

      def peek
        return @tokens[@pos] if @pos < @tokens.length

        MoveToken.new(kind: TOK_EOF, value: "", line: 0, col: 0)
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

      def loc
        tok = peek
        SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)
      end

      def add_error(msg)
        @errors << Diagnostic.new(message: msg, severity: Severity::ERROR)
      end

      # -- Top-level parsing -----------------------------------------------

      def skip_use_decl
        advance until check(TOK_SEMICOLON) || check(TOK_EOF)
        match_tok(TOK_SEMICOLON)
      end

      def parse_contract
        # F-0424: `use` lines go inside the module.
        while check_ident("use")
          @errors << Frontend.lex_error(OUTSIDE_CONTRACT, @file_name, peek.line, peek.col)
          skip_use_decl
        end

        # `unsafe module Name { ... }` marks an UnsafeSmartContract -- the
        # asm-escape-hatch base class. Plain `module Name { ... }` infers
        # SmartContract / StatefulSmartContract structurally as before.
        is_unsafe = check_ident("unsafe")
        advance if is_unsafe

        # module ContractName { ... }
        # N-490: the synthesized constructor is anchored at the first struct's
        # `struct` keyword (the `resource` token when it stands alone), or at
        # `module` when the contract declares no struct.
        ctor_loc = loc
        saw_struct = false
        expect_ident("module")
        name_tok = expect(TOK_IDENT)
        contract_name = name_tok.value
        expect(TOK_LBRACE)

        parent_class = is_unsafe ? "UnsafeSmartContract" : "SmartContract"
        properties = []
        methods = []
        unknown_end = nil # where the last run of unknown tokens ended

        while !check(TOK_RBRACE) && !check(TOK_EOF)
          # N-093: attributes before a function (`#[sighash(...)]`). Anything
          # else they precede reads neither directive, so each one is refused.
          attrs = parse_attributes
          if !attrs.empty? && !(check_ident("public") || check_ident("fun"))
            report_lost_attributes(attrs)
          end

          if check_ident("resource") || check_ident("struct")
            is_resource = peek.value == "resource"
            kind_loc = loc
            advance
            # "resource struct"
            if check_ident("struct")
              kind_loc = loc
              advance
            end
            unless saw_struct
              saw_struct = true
              ctor_loc = kind_loc
            else
              @errors << Frontend.lex_error(MOVE_SECOND_STRUCT, @file_name, kind_loc.line, kind_loc.column)
            end

            # Struct name (skip, should match module name)
            if check(TOK_IDENT) && !check_ident("has")
              advance
            end

            # Optional "has key, store" abilities. `StatefulSmartContract`
            # among them names the base class (F-0455).
            names_stateful = false
            if check_ident("has")
              advance
              while !check(TOK_LBRACE) && !check(TOK_EOF)
                names_stateful = true if advance.value == "StatefulSmartContract"
              end
            end

            expect(TOK_LBRACE)
            has_mutable = false

            while !check(TOK_RBRACE) && !check(TOK_EOF)
              prop_loc = loc
              # N-093: `#[embed_always]` before a field is the native spelling
              # of `@embedAlways`; `#[sighash(...)]` here annotates nothing.
              embed_always = false
              parse_attributes.each do |attr|
                if attr[:kind] == :embed_always
                  embed_always = true
                else
                  report_lost_attributes([attr])
                end
              end
              prop_name_raw = expect(TOK_IDENT).value
              prop_name = declare(prop_name_raw)
              expect(TOK_COLON)

              # Check for &mut (mutable reference)
              readonly = true
              if check(TOK_AMP)
                advance
                if check_ident("mut")
                  advance
                  readonly = false
                end
              end

              type_node = parse_move_type
              has_mutable = true unless readonly

              # Optional initializer: = value
              initializer = nil
              if check(TOK_ASSIGN)
                advance
                initializer = parse_expression
              end

              properties << PropertyNode.new(
                name: prop_name,
                type: type_node,
                readonly: readonly,
                initializer: initializer,
                embed_always: embed_always,
                source_location: prop_loc
              )

              match_tok(TOK_COMMA)
            end
            expect(TOK_RBRACE)

            parent_class = "StatefulSmartContract" if (is_resource || has_mutable || names_stateful) && !is_unsafe
          elsif check_ident("public") || check_ident("fun")
            method, has_mut_recv = parse_function_with_mut(attrs)
            parent_class = "StatefulSmartContract" if has_mut_recv && !is_unsafe
            methods << method
          elsif check_ident("use")
            skip_use_decl
          else
            # F-0424: one error for a run of unknown tokens.
            if @pos != unknown_end
              @errors << Frontend.lex_error(MOVE_UNKNOWN_ITEM, @file_name, peek.line, peek.col)
            end
            advance
            unknown_end = @pos
          end
        end
        expect(TOK_RBRACE)
        @errors << Frontend.lex_error(OUTSIDE_CONTRACT, @file_name, peek.line, peek.col) unless check(TOK_EOF)

        # Determine parent class from property mutability (skipped for the
        # explicit `unsafe module` spelling, which is authoritative).
        has_mutable = properties.any? { |p| !p.readonly }
        parent_class = "StatefulSmartContract" if has_mutable && !is_unsafe

        # Build constructor -- only non-initialized properties become params
        default_loc = ctor_loc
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

        ContractNode.new(
          name: contract_name,
          parent_class: parent_class,
          properties: properties,
          constructor: constructor,
          methods: methods,
          source_file: @file_name
        )
      end

      # -- Expect an identifier with a specific value -----------------------

      def expect_ident(value)
        tok = advance
        if tok.kind != TOK_IDENT || tok.value != value
          add_error("line #{tok.line}: expected '#{value}', got #{tok.value.inspect}")
        end
        tok
      end

      # -- Type parsing -----------------------------------------------------

      def parse_move_type
        name_tok = expect(TOK_IDENT)
        name = name_tok.value

        # FixedArray<T, N> — nestable. The lexer forms `>>` as a shift
        # token; `consume_generic_close` splits it back into two `>` so
        # `FixedArray<FixedArray<bigint, 2>, 2>` closes cleanly.
        if name == "FixedArray" && check(TOK_LT)
          advance # <
          inner = nested { parse_move_type }
          expect(TOK_COMMA)
          size_tok = expect(TOK_NUMBER)
          size = begin
            Integer(size_tok.value, 0)
          rescue ArgumentError
            add_error("line #{size_tok.line}: FixedArray length must be a non-negative integer literal")
            0
          end
          consume_generic_close
          return FixedArrayType.new(element: inner, length: size)
        end

        if name == "vector" && check(TOK_LT)
          @errors << Frontend.lex_error(MOVE_NO_VECTOR, @file_name, name_tok.line, name_tok.col)
          advance # <
          _inner = nested { parse_move_type }
          consume_generic_close
          return PrimitiveType.new(name: "ByteString")
        end

        Frontend.move_map_type(name)
      end

      # Close a generic-argument list. Accepts either a plain `>` or splits
      # a `>>` shift token in place into two `>` so an enclosing close can
      # consume the remaining half.
      def consume_generic_close
        if check(TOK_GT)
          advance
          return
        end
        if check(TOK_SHR)
          # Rewrite the current `>>` to `>` so the outer close consumes it.
          tok = @tokens[@pos]
          @tokens[@pos] = MoveToken.new(kind: TOK_GT, value: ">", line: tok.line, col: tok.col + 1)
          return
        end
        expect(TOK_GT)
      end

      # -- Function parsing -------------------------------------------------

      # N-093: parse `#[...]` attributes. Only `#[embed_always]` and
      # `#[sighash(FLAGS)]` exist; any other attribute is refused (it would
      # otherwise be ignored). For `sighash`, +:flags+ is the `|`-joined
      # identifier list, or nil when the parentheses hold anything else or are
      # missing.
      def parse_attributes
        attrs = []
        while check(TOK_HASH)
          attr_loc = loc
          advance
          expect(TOK_LBRACKET)
          name = check(TOK_IDENT) ? advance.value : ""
          flags = nil
          has_args = false
          if check(TOK_LPAREN)
            has_args = true
            advance
            text = +""
            ok = true
            depth = 1
            until check(TOK_EOF)
              t = peek
              depth += 1 if t.kind == TOK_LPAREN
              if t.kind == TOK_RPAREN
                depth -= 1
                break if depth.zero?
              end
              if t.kind == TOK_IDENT || t.kind == TOK_PIPE
                text << t.value
              else
                ok = false
              end
              advance
            end
            expect(TOK_RPAREN)
            flags = ok ? text : nil
          end
          advance while !check(TOK_RBRACKET) && !check(TOK_EOF)
          expect(TOK_RBRACKET)
          if name == "embed_always" && !has_args
            attrs << { kind: :embed_always, flags: nil, loc: attr_loc }
          elsif name == "sighash"
            attrs << { kind: :sighash, flags: flags, loc: attr_loc }
          else
            @errors << Diagnostic.new(
              message: SighashDirective.unknown_move_attribute_message(name + (has_args ? "(...)" : "")),
              severity: Severity::ERROR,
              loc: attr_loc
            )
          end
        end
        attrs
      end

      def report_lost_attributes(attrs)
        attrs.each do |attr|
          @errors << Diagnostic.new(
            message: SighashDirective.lost_directive_message(attr[:kind] == :sighash ? "@sighash" : "@embedAlways"),
            severity: Severity::ERROR,
            loc: attr[:loc]
          )
        end
      end

      # Returns [MethodNode, has_mut_receiver]
      def parse_function_with_mut(attrs = [])
        location = loc
        visibility = "private"
        has_mut_receiver = false

        if check_ident("public")
          advance
          visibility = "public"
        end

        expect_ident("fun")
        raw_name = expect(TOK_IDENT).value
        name = declare(raw_name)

        expect(TOK_LPAREN)
        params = []
        while !check(TOK_RPAREN) && !check(TOK_EOF)
          # Skip &self, &mut self, self: &ContractName
          is_mut = false
          if check(TOK_AMP)
            advance
            if check_ident("mut")
              advance
              is_mut = true
            end
            if check_ident("self")
              has_mut_receiver = true if is_mut
              advance
              match_tok(TOK_COMMA)
              next
            end
          end
          if check_ident("self")
            advance
            match_tok(TOK_COMMA)
            next
          end

          p_loc = loc
          p_name_raw = expect(TOK_IDENT).value

          # Check if this is "contract: &Type" pattern (skip it)
          if check(TOK_COLON)
            advance
            # Skip reference markers
            if check(TOK_AMP)
              advance
              if check_ident("mut")
                advance
                is_mut = true
              end
            end
            p_type = parse_move_type

            # If param name is 'contract' or 'self', skip it
            if p_name_raw == "contract" || p_name_raw == "self"
              has_mut_receiver = true if is_mut
              match_tok(TOK_COMMA)
              next
            end

            @errors << Frontend.lex_error(MOVE_MUT_PARAM, @file_name, p_loc.line, p_loc.column) if is_mut

            params << ParamNode.new(
              name: declare(p_name_raw),
              type: p_type
            )
          end

          expect(TOK_COMMA) unless check(TOK_RPAREN)
        end
        expect(TOK_RPAREN)

        # Optional return type
        has_return_type = false
        declared_ret = nil
        if check(TOK_COLON)
          advance
          # N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
          ret_type = parse_move_type
          Frontend.reject_unknown_return_type(@errors, ret_type, name, location, visibility == "public")
          declared_ret = Frontend.declared_return_type(ret_type)
          has_return_type = true
        end

        expect(TOK_LBRACE)
        body = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          # Skip stray semicolons (e.g. `};` after an if/while block).
          if check(TOK_SEMICOLON)
            advance
            next
          end
          body << parse_statement
        end
        expect(TOK_RBRACE)

        body = fold_while_as_for(body)
        # Every nested block folded itself on the way up, so a stub that
        # survives to here -- at ANY depth -- is a `while` the bounded-loop
        # model cannot represent. Refuse it rather than lower a dummy iterator.
        report_unfolded_whiles(body)

        # Move allows an implicit return of the final expression when the
        # function declares a return type. Convert the trailing expression
        # statement into an explicit return statement so the type checker
        # can infer the method's return type.
        # N-511: also through the arms of a trailing if/else.
        TailReturn.promote(body) if has_return_type

        # N-093: `#[sighash(FLAGS)]` on the function; `#[embed_always]` here
        # annotates nothing.
        report_lost_attributes(attrs.reject { |a| a[:kind] == :sighash })
        sighash = SighashDirective.resolve_native_sighash(
          name,
          visibility == "public",
          attrs.select { |a| a[:kind] == :sighash }.map { |a| a[:flags] }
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
        [method, has_mut_receiver]
      end

      # -- Statement parsing -------------------------------------------------

      def parse_statement
        nested { parse_statement_inner }
      end

      def parse_statement_inner
        location = loc

        # assert!(expr, code) -> assert(expr)
        if check(TOK_ASSERT_BANG)
          advance
          expect(TOK_LPAREN)
          expr = parse_expression
          # Skip optional error code
          if match_tok(TOK_COMMA)
            code_loc = loc
            unless parse_expression.is_a?(BigIntLiteral)
              @errors << Frontend.lex_error(MOVE_ASSERT_CODE, @file_name, code_loc.line, code_loc.column)
            end
          end
          expect(TOK_RPAREN)
          expect(TOK_SEMICOLON)
          return ExpressionStmt.new(
            expr: CallExpr.new(
              callee: Identifier.new(name: "assert"),
              args: [expr]
            ),
            source_location: location
          )
        end

        # assert_eq!(a, b) -> assert(a === b)
        if check(TOK_ASSERTEQ_BANG)
          advance
          expect(TOK_LPAREN)
          left_expr = parse_expression
          expect(TOK_COMMA)
          right_expr = parse_expression
          if match_tok(TOK_COMMA)
            @errors << Frontend.lex_error(MOVE_ASSERT_EQ_CODE, @file_name, peek.line, peek.col)
            parse_expression
          end
          expect(TOK_RPAREN)
          expect(TOK_SEMICOLON)
          return ExpressionStmt.new(
            expr: CallExpr.new(
              callee: Identifier.new(name: "assert"),
              args: [BinaryExpr.new(op: "===", left: left_expr, right: right_expr)]
            ),
            source_location: location
          )
        end

        # let [mut] name [: type] = expr;
        if check_ident("let")
          advance
          mutable = false
          if check_ident("mut")
            advance
            mutable = true
          end
          var_name = declare(expect(TOK_IDENT).value)
          var_type = nil
          if match_tok(TOK_COLON)
            var_type = parse_move_type
          end
          expect(TOK_ASSIGN)
          init = parse_expression
          expect(TOK_SEMICOLON)
          return VariableDeclStmt.new(
            name: var_name,
            type: var_type,
            mutable: mutable,
            init: init,
            source_location: location
          )
        end

        # if
        if check_ident("if")
          return parse_if_statement(location)
        end

        # while (cond) { ... }
        if check_ident("while")
          return parse_while_statement(location)
        end

        # loop { ... }
        if check_ident("loop")
          return parse_loop_statement(location)
        end

        # return
        if check_ident("return")
          advance
          value = nil
          if !check(TOK_SEMICOLON) && !check(TOK_RBRACE) && !check(TOK_EOF)
            value = parse_expression
          end
          match_tok(TOK_SEMICOLON)
          return ReturnStmt.new(value: value, source_location: location)
        end

        # Expression statement
        expr = parse_expression

        # Assignment: expr = value
        if match_tok(TOK_ASSIGN)
          value = parse_expression
          expect(TOK_SEMICOLON)
          target = convert_move_expr(expr)
          return AssignmentStmt.new(target: target, value: value, source_location: location)
        end

        # Compound assignment: +=
        if match_tok(TOK_PLUSEQ)
          rhs = parse_expression
          expect(TOK_SEMICOLON)
          target = convert_move_expr(expr)
          return AssignmentStmt.new(
            target: target,
            value: BinaryExpr.new(op: "+", left: target, right: rhs),
            source_location: location
          )
        end

        # Compound assignment: -=
        if match_tok(TOK_MINUSEQ)
          rhs = parse_expression
          expect(TOK_SEMICOLON)
          target = convert_move_expr(expr)
          return AssignmentStmt.new(
            target: target,
            value: BinaryExpr.new(op: "-", left: target, right: rhs),
            source_location: location
          )
        end

        match_tok(TOK_SEMICOLON)
        ExpressionStmt.new(expr: expr, source_location: location)
      end

      def convert_move_expr(expr)
        # Convert Move-style &contract.field to this.field
        if expr.is_a?(MemberExpr) && expr.object.is_a?(Identifier) && expr.object.name == "contract"
          return PropertyAccessExpr.new(property: Frontend.move_snake_to_camel(expr.property))
        end
        expr
      end

      def parse_if_statement(location)
        expect_ident("if")
        expect(TOK_LPAREN)
        condition = parse_expression
        expect(TOK_RPAREN)
        expect(TOK_LBRACE)

        then_block = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          if check(TOK_SEMICOLON)
            advance
            next
          end
          then_block << parse_statement
        end
        expect(TOK_RBRACE)

        else_block = []
        if check_ident("else")
          advance
          if check_ident("if")
            # `else if (...)` is sugar for `else { if (...) }` -- same AST as
            # the nested form, located at the inner `if` keyword.
            else_block << parse_if_statement(loc)
          else
            expect(TOK_LBRACE)
            while !check(TOK_RBRACE) && !check(TOK_EOF)
              if check(TOK_SEMICOLON)
                advance
                next
              end
              else_block << parse_statement
            end
            expect(TOK_RBRACE)
          end
        end

        IfStmt.new(
          condition: condition,
          then: fold_while_as_for(then_block),
          else_: fold_while_as_for(else_block),
          source_location: location
        )
      end

      def parse_while_statement(location)
        expect_ident("while")
        has_paren = match_tok(TOK_LPAREN)
        condition = parse_expression
        if has_paren
          expect(TOK_RPAREN)
        end
        expect(TOK_LBRACE)
        body = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          if check(TOK_SEMICOLON)
            advance
            next
          end
          body << parse_statement
        end
        expect(TOK_RBRACE)
        ForStmt.new(
          init: VariableDeclStmt.new(
            name: MOVE_WHILE_STUB_ITER,
            type: nil,
            mutable: true,
            init: BigIntLiteral.new(value: 0),
            source_location: location
          ),
          condition: condition,
          update: ExpressionStmt.new(
            expr: BigIntLiteral.new(value: 0),
            source_location: location
          ),
          body: fold_while_as_for(body),
          source_location: location
        )
      end

      # Iterator name of the synthetic ForStmt `parse_while_statement` emits
      # for a `while` that has not yet been folded into a counting loop. It is
      # a placeholder, never a real induction variable -- a surviving one is
      # refused by `report_unfolded_whiles`.
      MOVE_WHILE_STUB_ITER = "_w"

      # Emitted for a `while` that is not a representable bounded counting loop.
      MOVE_WHILE_SHAPE_DIAGNOSTIC =
        "Move `while` must be a bounded counting loop: " \
        "`let i = K; while (i < N) { ...; i = i + 1; }`, or the counting-down form " \
        "`let i = K; while (i > N) { ...; i = i - 1; }`. The iterator declaration, " \
        "the comparison direction and a unit step must all agree."

      # Fold the canonical Move bounded-loop patterns
      #
      #   let i: Int = K;          let i: Int = K;
      #   while (i < N) {          while (i > N) {
      #     ...                      ...
      #     i = i + 1;               i = i - 1;
      #   }                        }
      #
      # into a single ForStmt whose init/condition/update match TypeScript's
      # native `for (let i = 0n; i < N; i++)`, so downstream ANF lowering emits
      # identical bounded-loop IR across all formats.
      #
      # The COUNTING-DOWN column used to be missing: the fold matched
      # `last.value.op == "+"` only, so `i = i - 1` fell through to the
      # unfolded stub -- a ForStmt over the dummy iterator `_w = 0` -- and ANF
      # lowering read start 0 off the dummy, inferred step -1 from the `>`, and
      # computed a trip count of 0. The loop body, and every assertion in it,
      # was dropped with no diagnostic.
      #
      # The step must be a literal 1 whose SIGN agrees with the comparison
      # direction. `i = i + 2` used to fold to `i++` and silently run the wrong
      # iterator values; `i = i - 1` under `i < N` never terminates.
      def fold_while_as_for(stmts)
        out = []
        i = 0
        while i < stmts.length
          s = stmts[i]
          nxt = stmts[i + 1]
          if s.is_a?(VariableDeclStmt) && move_while_stub?(nxt)
            folded = fold_counting_while(s, nxt)
            if folded
              out << folded
              i += 2
              next
            end
          end
          out << s
          i += 1
        end
        out
      end

      # Whether `stmt` is the shape `parse_while_statement` emits unfolded.
      def move_while_stub?(stmt)
        stmt.is_a?(ForStmt) && stmt.init.is_a?(VariableDeclStmt) &&
          stmt.init.name == MOVE_WHILE_STUB_ITER
      end

      # Fold `decl` + a `while` stub into a real counting ForStmt, or return
      # nil when the pair is not a representable counting loop.
      def fold_counting_while(decl, stub)
        iter_name = decl.name
        # N-115: `while (5 > i)` folds exactly like `while (i < 5)`.
        cond = LoopCondition.normalize(stub.condition, iter_name)
        return nil unless cond.is_a?(BinaryExpr)
        return nil unless cond.left.is_a?(Identifier) && cond.left.name == iter_name

        # `<`/`<=` counts up, `>`/`>=` counts down. Any other comparison is not
        # a loop bound the unrolled model can represent.
        case cond.op
        when "<", "<=" then ascending = true
        when ">", ">=" then ascending = false
        else return nil
        end

        # The step is the last statement of the while body.
        return nil if stub.body.empty?

        last = stub.body.last
        return nil unless last.is_a?(AssignmentStmt)
        return nil unless last.target.is_a?(Identifier) && last.target.name == iter_name
        return nil unless last.value.is_a?(BinaryExpr)
        return nil unless ["+", "-"].include?(last.value.op)

        is_iter = ->(e) { e.is_a?(Identifier) && e.name == iter_name }
        is_one = ->(e) { e.is_a?(BigIntLiteral) && e.value == 1 }
        # Accept `i + 1`, `1 + i` (addition only) and `i - 1`.
        unit_step =
          if last.value.op == "+"
            (is_iter.call(last.value.left) && is_one.call(last.value.right)) ||
              (is_one.call(last.value.left) && is_iter.call(last.value.right))
          else
            is_iter.call(last.value.left) && is_one.call(last.value.right)
          end
        return nil unless unit_step
        # The step's sign must agree with the comparison direction.
        return nil unless ascending == (last.value.op == "+")

        update_expr =
          if ascending
            IncrementExpr.new(operand: Identifier.new(name: iter_name), prefix: false)
          else
            DecrementExpr.new(operand: Identifier.new(name: iter_name), prefix: false)
          end

        ForStmt.new(
          init: VariableDeclStmt.new(
            name: iter_name,
            type: decl.type,
            mutable: true,
            init: decl.init,
            source_location: decl.source_location
          ),
          condition: cond,
          update: ExpressionStmt.new(expr: update_expr, source_location: stub.source_location),
          body: stub.body[0...-1],
          source_location: stub.source_location
        )
      end

      # Report every `while` stub that survived the fold, at any nesting depth.
      #
      # A surviving stub is not a loop -- it is a ForStmt over a dummy
      # iterator, and every downstream pass reads a trip count off it as if it
      # were real. Refusing is the only honest outcome.
      def report_unfolded_whiles(stmts)
        stmts.each do |stmt|
          if stmt.is_a?(ForStmt)
            add_error(MOVE_WHILE_SHAPE_DIAGNOSTIC) if move_while_stub?(stmt)
            report_unfolded_whiles(stmt.body)
          elsif stmt.is_a?(IfStmt)
            report_unfolded_whiles(stmt.then)
            report_unfolded_whiles(stmt.else_) if stmt.else_
          end
        end
      end

      def parse_loop_statement(location)
        expect_ident("loop")
        expect(TOK_LBRACE)
        body = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          if check(TOK_SEMICOLON)
            advance
            next
          end
          body << parse_statement
        end
        expect(TOK_RBRACE)
        ForStmt.new(
          init: VariableDeclStmt.new(
            name: "_l",
            type: nil,
            mutable: true,
            init: BigIntLiteral.new(value: 0),
            source_location: location
          ),
          condition: BoolLiteral.new(value: true),
          update: ExpressionStmt.new(
            expr: BigIntLiteral.new(value: 0),
            source_location: location
          ),
          body: fold_while_as_for(body),
          source_location: location
        )
      end

      # -- Expression parsing (precedence climbing) -------------------------

      def parse_expression
        nested { parse_or }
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
          if match_tok(TOK_SHL)
            left = BinaryExpr.new(op: "<<", left: left, right: parse_additive, source_location: start)
          elsif match_tok(TOK_SHR)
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
        op_loc = loc
        if match_tok(TOK_BANG)
          return UnaryExpr.new(op: "!", operand: nested { parse_unary }, source_location: op_loc)
        end
        if match_tok(TOK_MINUS)
          return UnaryExpr.new(op: "-", operand: nested { parse_unary }, source_location: op_loc)
        end
        if match_tok(TOK_TILDE)
          return UnaryExpr.new(op: "~", operand: nested { parse_unary }, source_location: op_loc)
        end
        # Dereference & -- skip
        if check(TOK_AMP)
          advance
          if check_ident("mut")
            advance
          end
          return parse_postfix
        end
        parse_postfix
      end

      def parse_postfix
        expr = parse_primary
        loop do
          if check(TOK_LPAREN)
            advance
            args = []
            while !check(TOK_RPAREN) && !check(TOK_EOF)
              args << parse_expression
              expect(TOK_COMMA) unless check(TOK_RPAREN)
            end
            expect(TOK_RPAREN)
            # Free helper functions in Move take `contract: &Self` as the first
            # argument. The parser drops `contract` from parameter lists on the
            # definition side, so strip a matching `contract`/`self` identifier
            # as the first argument at call sites too.
            if expr.is_a?(Identifier) && !args.empty? && args.first.is_a?(Identifier) &&
               (args.first.name == "contract" || args.first.name == "self")
              args = args[1..]
            end
            expr = CallExpr.new(callee: expr, args: args)
          elsif match_tok(TOK_DOT)
            prop = Frontend.move_snake_to_camel(expect(TOK_IDENT).value)
            if expr.is_a?(Identifier) && (expr.name == "self" || expr.name == "contract")
              expr = PropertyAccessExpr.new(property: prop)
            else
              expr = MemberExpr.new(object: expr, property: prop)
            end
          elsif match_tok(TOK_COLONCOLON)
            member = expect(TOK_IDENT).value
            # module::function -> just function name
            expr = Identifier.new(name: Frontend.move_snake_to_camel(member))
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

        # Array literal
        if tok.kind == TOK_LBRACKET
          advance
          elements = []
          while !check(TOK_RBRACKET) && !check(TOK_EOF)
            elements << parse_expression
            expect(TOK_COMMA) unless check(TOK_RBRACKET)
          end
          expect(TOK_RBRACKET)
          return ArrayLiteralExpr.new(elements: elements)
        end

        # Identifier
        if tok.kind == TOK_IDENT
          advance
          # R-113: consult the anchored table on the RAW name first, mirroring
          # the TS tier (+preserved+ in 01-parse-move.ts) and the Go tier
          # (+moveMapBuiltin+, whose map carries the raw spellings). Several
          # Runar builtin names legitimately contain an underscore before a
          # CAPITAL -- +verifyECDSA_P256+ -- and the old +gsub(/_([a-z0-9])/)+
          # preserved them only by accident, because it refused to uppercase
          # after +_+ unless the next character was lower-case. Now that the
          # normalisation matches the other six tiers, they have to be
          # anchored explicitly.
          anchored = MOVE_ANCHORED_NAMES[tok.value]
          return Identifier.new(name: anchored, source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)) if anchored

          name = Frontend.move_snake_to_camel(tok.value)
          mapped = Frontend.move_map_builtin(name)
          return Identifier.new(name: mapped, source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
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

    # Parse a Move-style Runar contract (.runar.move).
    #
    # @param source [String] the source code
    # @param file_name [String] the file name (used in diagnostics)
    # @return [ParseResult]
    def self.parse_move(source, file_name)
      # F-011: run the parser below and keep its tokenizer's diagnostics.
      # DoS-bound size guard, enforced at every exported parser entry, not
      # just _parse_source. N-136.
      RunarCompiler::Frontend::InputLimits.assert_source_bytes_under_limit(source)
      # X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
      lone_cr = RunarCompiler::Frontend::InputLimits.lone_cr_guard_result(source)
      return lone_cr unless lone_cr.nil?

      lex = []
      Frontend.with_lex_errors(
        InputLimits.with_nesting_limit(file_name) { _parse_move_tokens(source, file_name, lex) }, lex
      )
    end

    def self._parse_move_tokens(source, file_name, lex)
      p = MoveParser.new(file_name)
      p.tokens = tokenize_move(source, lex, file_name)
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
