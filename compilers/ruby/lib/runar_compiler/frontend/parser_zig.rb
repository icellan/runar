# frozen_string_literal: true

# Zig format parser (.runar.zig) for the Runar compiler.
#
# Ported from packages/runar-compiler/src/passes/01-parse-zig.ts.
# Hand-written tokenizer + recursive descent parser for Zig-like syntax.
#
# Zig syntax conventions used in Runar contracts:
#   - `const runar = @import("runar");` -- skipped import
#   - `pub const Name = struct { ... };` -- contract declaration
#   - `pub const Contract = runar.SmartContract;` / `runar.StatefulSmartContract;`
#   - Struct fields with optional `= initializer`
#   - `pub fn init(self: *Name, ...)` -- constructor
#   - `pub fn method(self: *Name, ...)` -- public methods
#   - `fn helper(self: *Name, ...)` -- private methods
#   - `self.property` -> PropertyAccessExpr
#   - `runar.builtin(...)` -> strip `runar.` prefix
#   - Zig types: `i8`-`i128`, `u8`-`u128` -> bigint; `bool` -> boolean
#   - While loops, if/else, compound assignment (`+=`, `-=`, etc.)
#   - `@divTrunc(a, b)` -> `a / b`, `@mod(a, b)` -> `((a % b) + b) % b`
#   - `@intCast(x)` -> just `x`; any other `@builtin` is refused (F-0548)

require "set"
require_relative "ast_nodes"
require_relative "diagnostic"
require_relative "parse_result"
require_relative "input_limits"
require_relative "sighash_directive"

module RunarCompiler
  module Frontend
    # -----------------------------------------------------------------------
    # Namespaced token constants to avoid collisions with other parsers
    # -----------------------------------------------------------------------

    module ZigTokens
      TOK_EOF       = 0
      TOK_IDENT     = 1
      TOK_NUMBER    = 2
      TOK_STRING    = 3
      TOK_LPAREN    = 4
      TOK_RPAREN    = 5
      TOK_LBRACE    = 6
      TOK_RBRACE    = 7
      TOK_LBRACKET  = 8
      TOK_RBRACKET  = 9
      TOK_SEMICOLON = 10
      TOK_COMMA     = 11
      TOK_DOT       = 12
      TOK_COLON     = 13
      TOK_AT        = 14
      TOK_ASSIGN    = 15
      TOK_EQEQ     = 16
      TOK_NOTEQ     = 17
      TOK_LT        = 18
      TOK_LTEQ      = 19
      TOK_GT        = 20
      TOK_GTEQ      = 21
      TOK_PLUS      = 22
      TOK_MINUS     = 23
      TOK_STAR      = 24
      TOK_SLASH     = 25
      TOK_PERCENT   = 26
      TOK_BANG      = 27
      TOK_TILDE     = 28
      TOK_AMP       = 29
      TOK_PIPE      = 30
      TOK_CARET     = 31
      TOK_AMPAMP    = 32
      TOK_PIPEPIPE  = 33
      TOK_LSHIFT    = 34
      TOK_RSHIFT    = 35
      TOK_PLUSEQ    = 36
      TOK_MINUSEQ   = 37
      TOK_STAREQ    = 38
      TOK_SLASHEQ   = 39
      TOK_PERCENTEQ = 40

      # Keywords
      TOK_PUB    = 50
      TOK_CONST  = 51
      TOK_VAR    = 52
      TOK_FN     = 53
      TOK_STRUCT = 54
      TOK_IF     = 55
      TOK_ELSE   = 56
      TOK_FOR    = 57
      TOK_WHILE  = 58
      TOK_RETURN = 59
      TOK_TRUE   = 60
      TOK_FALSE  = 61
      TOK_VOID   = 62
    end

    # -----------------------------------------------------------------------
    # Type mappings
    # -----------------------------------------------------------------------

    ZIG_TYPE_MAP = {
      "i8"          => "bigint",
      "i16"         => "bigint",
      "i32"         => "bigint",
      "i64"         => "bigint",
      "i128"        => "bigint",
      "isize"       => "bigint",
      "comptime_int" => "bigint",
      "bool"        => "boolean",
      "void"        => "void",
      "Bigint"      => "bigint",
      "BigintBig"   => "bigint",
      "ByteString"  => "ByteString",
      "PubKey"      => "PubKey",
      "Sig"         => "Sig",
      "Sha256"      => "Sha256",
      "Sha256Digest" => "Sha256",
      "Ripemd160"   => "Ripemd160",
      "Addr"        => "Addr",
      "SigHashPreimage" => "SigHashPreimage",
      "RabinSig"    => "RabinSig",
      "RabinPubKey" => "RabinPubKey",
      "Point"       => "Point",
      "P256Point"   => "P256Point",
      "P384Point"   => "P384Point",
    }.freeze

    ZIG_KEYWORDS = {
      "pub"    => ZigTokens::TOK_PUB,
      "const"  => ZigTokens::TOK_CONST,
      "var"    => ZigTokens::TOK_VAR,
      "fn"     => ZigTokens::TOK_FN,
      "struct" => ZigTokens::TOK_STRUCT,
      "if"     => ZigTokens::TOK_IF,
      "else"   => ZigTokens::TOK_ELSE,
      "for"    => ZigTokens::TOK_FOR,
      "while"  => ZigTokens::TOK_WHILE,
      "return" => ZigTokens::TOK_RETURN,
      "true"   => ZigTokens::TOK_TRUE,
      "false"  => ZigTokens::TOK_FALSE,
      "void"   => ZigTokens::TOK_VOID,
      "and"    => ZigTokens::TOK_AMPAMP,
      "or"     => ZigTokens::TOK_PIPEPIPE,
    }.freeze

    # -----------------------------------------------------------------------
    # Token struct (reusable across parsers via keyword_init Struct)
    # -----------------------------------------------------------------------

    ZigToken = Struct.new(:kind, :value, :line, :col, keyword_init: true)

    # -----------------------------------------------------------------------
    # Tokenizer
    # -----------------------------------------------------------------------

    TWO_CHAR_ZIG_OPS = {
      "==" => ZigTokens::TOK_EQEQ,
      "!=" => ZigTokens::TOK_NOTEQ,
      "<=" => ZigTokens::TOK_LTEQ,
      ">=" => ZigTokens::TOK_GTEQ,
      "+=" => ZigTokens::TOK_PLUSEQ,
      "-=" => ZigTokens::TOK_MINUSEQ,
      "*=" => ZigTokens::TOK_STAREQ,
      "/=" => ZigTokens::TOK_SLASHEQ,
      "%=" => ZigTokens::TOK_PERCENTEQ,
      "&&" => ZigTokens::TOK_AMPAMP,
      "||" => ZigTokens::TOK_PIPEPIPE,
      "<<" => ZigTokens::TOK_LSHIFT,
      ">>" => ZigTokens::TOK_RSHIFT,
    }.freeze

    ONE_CHAR_ZIG_OPS = {
      "(" => ZigTokens::TOK_LPAREN,
      ")" => ZigTokens::TOK_RPAREN,
      "{" => ZigTokens::TOK_LBRACE,
      "}" => ZigTokens::TOK_RBRACE,
      "[" => ZigTokens::TOK_LBRACKET,
      "]" => ZigTokens::TOK_RBRACKET,
      ";" => ZigTokens::TOK_SEMICOLON,
      "," => ZigTokens::TOK_COMMA,
      "." => ZigTokens::TOK_DOT,
      ":" => ZigTokens::TOK_COLON,
      "@" => ZigTokens::TOK_AT,
      "=" => ZigTokens::TOK_ASSIGN,
      "<" => ZigTokens::TOK_LT,
      ">" => ZigTokens::TOK_GT,
      "+" => ZigTokens::TOK_PLUS,
      "-" => ZigTokens::TOK_MINUS,
      "*" => ZigTokens::TOK_STAR,
      "/" => ZigTokens::TOK_SLASH,
      "%" => ZigTokens::TOK_PERCENT,
      "!" => ZigTokens::TOK_BANG,
      "~" => ZigTokens::TOK_TILDE,
      "&" => ZigTokens::TOK_AMP,
      "|" => ZigTokens::TOK_PIPE,
      "^" => ZigTokens::TOK_CARET,
    }.freeze

    # Tokenize a Zig source string into an array of ZigToken structs.
    #
    # @param source [String]
    # @return [Array<ZigToken>]
    def self.tokenize_zig(source, lex = [], file_name = "")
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
          while i < n && source[i] != "\n" && source[i] != "\r"
            i += 1
          end
          next
        end

        # F-0717: Zig has no block comments. Skipped after the error.
        if ch == "/" && i + 1 < n && source[i + 1] == "*"
          lex << Frontend.lex_error(ZIG_BLOCK_COMMENT, file_name, line, col)
          i += 2
          col += 2
          found_end = false
          while i + 1 < n
            if source[i] == "*" && source[i + 1] == "/"
              i += 2
              col += 2
              found_end = true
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
          unless found_end
            i += 1 if i < n
          end
          next
        end

        start_col = col

        # String literals (double quotes)
        if ch == '"'
          i += 1
          col += 1
          start = i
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
          val = source[start...i]
          if i < n && source[i] == '"'
            i += 1
            col += 1
          else
            lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, line, start_col)
          end
          tokens << ZigToken.new(kind: ZigTokens::TOK_STRING, value: val, line: line, col: start_col)
          next
        end

        # Numbers (F-026): the whole glued [0-9A-Za-z_] run is one Zig integer
        # literal. Stopping at the first non-digit read `0b1010` as `0` + `b1010`.
        if ch >= "0" && ch <= "9"
          stop, num_str, = IntLiteral.lex_number("zig", source, i, lex, file_name, line, start_col)
          col += stop - i
          i = stop
          tokens << ZigToken.new(kind: ZigTokens::TOK_NUMBER, value: num_str, line: line, col: start_col)
          next
        end

        # Identifiers and keywords
        if (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch == "_"
          start = i
          while i < n && ((source[i] >= "a" && source[i] <= "z") ||
                          (source[i] >= "A" && source[i] <= "Z") ||
                          (source[i] >= "0" && source[i] <= "9") ||
                          source[i] == "_")
            i += 1
            col += 1
          end
          word = source[start...i]
          kind = ZIG_KEYWORDS[word] || ZigTokens::TOK_IDENT
          tokens << ZigToken.new(kind: kind, value: word, line: line, col: start_col)
          next
        end

        # Two-character operators
        if i + 1 < n
          two = source[i, 2]
          two_kind = TWO_CHAR_ZIG_OPS[two]
          unless two_kind.nil?
            tokens << ZigToken.new(kind: two_kind, value: two, line: line, col: start_col)
            i += 2
            col += 2
            next
          end
        end

        # Single-character operators
        one_kind = ONE_CHAR_ZIG_OPS[ch]
        unless one_kind.nil?
          tokens << ZigToken.new(kind: one_kind, value: ch, line: line, col: start_col)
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

      tokens << ZigToken.new(kind: ZigTokens::TOK_EOF, value: "", line: line, col: col)
      tokens
    end

    # -----------------------------------------------------------------------
    # Helper: map Zig type name to Runar type node
    # -----------------------------------------------------------------------

    def self.map_zig_type(name)
      ZIG_TYPE_MAP[name] || name
    end

    def self.zig_make_type_node(name)
      mapped = map_zig_type(name)
      if PRIMITIVE_TYPE_NAMES.include?(mapped)
        PrimitiveType.new(name: mapped)
      else
        CustomType.new(name: mapped)
      end
    end

    # -----------------------------------------------------------------------
    # Parser
    # -----------------------------------------------------------------------

    class ZigParser
      include InputLimits::NestingCounter

      # Define token constants directly on the class to avoid Ruby's lexical
      # constant lookup finding identically-named constants from other parsers
      # that leak into the Frontend module (e.g., parser_ruby.rb defines
      # TOK_* at the Frontend level). `include ZigTokens` only affects method
      # resolution, not constant resolution in Ruby, so we duplicate here.
      TOK_EOF       = ZigTokens::TOK_EOF
      TOK_IDENT     = ZigTokens::TOK_IDENT
      TOK_NUMBER    = ZigTokens::TOK_NUMBER
      TOK_STRING    = ZigTokens::TOK_STRING
      TOK_LPAREN    = ZigTokens::TOK_LPAREN
      TOK_RPAREN    = ZigTokens::TOK_RPAREN
      TOK_LBRACE    = ZigTokens::TOK_LBRACE
      TOK_RBRACE    = ZigTokens::TOK_RBRACE
      TOK_LBRACKET  = ZigTokens::TOK_LBRACKET
      TOK_RBRACKET  = ZigTokens::TOK_RBRACKET
      TOK_SEMICOLON = ZigTokens::TOK_SEMICOLON
      TOK_COMMA     = ZigTokens::TOK_COMMA
      TOK_DOT       = ZigTokens::TOK_DOT
      TOK_COLON     = ZigTokens::TOK_COLON
      TOK_AT        = ZigTokens::TOK_AT
      TOK_ASSIGN    = ZigTokens::TOK_ASSIGN
      TOK_EQEQ     = ZigTokens::TOK_EQEQ
      TOK_NOTEQ     = ZigTokens::TOK_NOTEQ
      TOK_LT        = ZigTokens::TOK_LT
      TOK_LTEQ      = ZigTokens::TOK_LTEQ
      TOK_GT        = ZigTokens::TOK_GT
      TOK_GTEQ      = ZigTokens::TOK_GTEQ
      TOK_PLUS      = ZigTokens::TOK_PLUS
      TOK_MINUS     = ZigTokens::TOK_MINUS
      TOK_STAR      = ZigTokens::TOK_STAR
      TOK_SLASH     = ZigTokens::TOK_SLASH
      TOK_PERCENT   = ZigTokens::TOK_PERCENT
      TOK_BANG      = ZigTokens::TOK_BANG
      TOK_TILDE     = ZigTokens::TOK_TILDE
      TOK_AMP       = ZigTokens::TOK_AMP
      TOK_PIPE      = ZigTokens::TOK_PIPE
      TOK_CARET     = ZigTokens::TOK_CARET
      TOK_AMPAMP    = ZigTokens::TOK_AMPAMP
      TOK_PIPEPIPE  = ZigTokens::TOK_PIPEPIPE
      TOK_LSHIFT    = ZigTokens::TOK_LSHIFT
      TOK_RSHIFT    = ZigTokens::TOK_RSHIFT
      TOK_PLUSEQ    = ZigTokens::TOK_PLUSEQ
      TOK_MINUSEQ   = ZigTokens::TOK_MINUSEQ
      TOK_STAREQ    = ZigTokens::TOK_STAREQ
      TOK_SLASHEQ   = ZigTokens::TOK_SLASHEQ
      TOK_PERCENTEQ = ZigTokens::TOK_PERCENTEQ
      TOK_PUB       = ZigTokens::TOK_PUB
      TOK_CONST     = ZigTokens::TOK_CONST
      TOK_VAR       = ZigTokens::TOK_VAR
      TOK_FN        = ZigTokens::TOK_FN
      TOK_STRUCT    = ZigTokens::TOK_STRUCT
      TOK_IF        = ZigTokens::TOK_IF
      TOK_ELSE      = ZigTokens::TOK_ELSE
      TOK_FOR       = ZigTokens::TOK_FOR
      TOK_WHILE     = ZigTokens::TOK_WHILE
      TOK_RETURN    = ZigTokens::TOK_RETURN
      TOK_TRUE      = ZigTokens::TOK_TRUE
      TOK_FALSE     = ZigTokens::TOK_FALSE
      TOK_VOID      = ZigTokens::TOK_VOID

      # N-009: the `while (cond) : (upd) { ... }` desugaring's merge
      # placeholder. #parse_while_statement always synthesizes this name as
      # the ForStmt's init; #parse_block_statements replaces it with the real
      # preceding declaration when one matches the update target. A LEADING
      # SPACE makes the name unspellable in `.runar.zig` source (no surface's
      # identifier lexer produces a token containing whitespace), so a
      # developer local can never collide with it -- a plain-identifier
      # placeholder would let a local literally named "__while_no_init" that
      # is not adjacent to its while alias the placeholder by string
      # equality, and the ANF lowerer's condition-iterator check would then
      # compare equal and silently unroll from this placeholder's start of 0
      # instead of the developer's real start.
      WHILE_NO_INIT_PLACEHOLDER = " __while_no_init"

      def initialize(file_name)
        @file_name = file_name
        @tokens = []
        @pos = 0
        @errors = []
        @bare_literal_ok = Set.new # N-448: token indexes of legal bare literals
        # F-0548: calls and `@mod`s parsed so far; `@mod` copies its divisor,
        # which must hold neither.
        @call_count = 0
        @contract_name = "UnnamedContract"
        @parent_class = "SmartContract"
        @properties = []
        @methods = []
        @constructor_node = nil
        # N-490: where the constructor statements the source does not write
        # (the implied super() and property assignments) are anchored: the
        # contract struct's `struct` keyword once it is parsed.
        @ctor_loc = SourceLocation.new(file: @file_name, line: 1, column: 0)
        @self_names = Set.new
        @stateful_context_names = Set.new
      end

      attr_accessor :tokens, :pos, :errors

      # -- Error helpers ----------------------------------------------------

      def add_error(msg)
        @errors << Diagnostic.new(message: msg, severity: Severity::ERROR)
      end

      # -- Token helpers ----------------------------------------------------

      def peek
        return @tokens[@pos] if @pos < @tokens.length

        ZigToken.new(kind: TOK_EOF, value: "", line: 0, col: 0)
      end

      def advance
        tok = peek
        @pos += 1 if @pos < @tokens.length
        tok
      end

      def expect(kind)
        tok = advance
        if tok.kind != kind
          @errors << Frontend.expected_token(ZigTokens, kind, tok, @file_name)
        end
        tok
      end

      def expect_ident(value)
        tok = advance
        if tok.kind != TOK_IDENT || tok.value != value
          add_error("line #{tok.line}: expected '#{value}', got #{tok.value.inspect}")
        end
        tok
      end

      def check(kind)
        peek.kind == kind
      end

      def check_ident(value)
        tok = peek
        tok.kind == TOK_IDENT && tok.value == value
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

      def peek_at(offset)
        idx = @pos + offset
        return @tokens[idx] if idx < @tokens.length

        ZigToken.new(kind: TOK_EOF, value: "", line: 0, col: 0)
      end

      # -- Top-level parsing ------------------------------------------------

      def parse_contract
        skip_runar_import

        # F-0424: the import, one contract struct, and nothing else.
        outside = nil
        while !check(TOK_EOF)
          if check(TOK_PUB) &&
             peek_at(1).kind == TOK_CONST &&
             peek_at(3).kind == TOK_ASSIGN
            contract = try_parse_contract_decl
            if contract
              outside ||= peek unless check(TOK_EOF)
              @errors << Frontend.lex_error(OUTSIDE_CONTRACT, @file_name, outside.line, outside.col) if outside
              return contract
            end
          end
          tok = advance
          outside ||= tok
        end

        add_error("Expected Zig contract declaration `pub const Name = struct { ... };`")

        ContractNode.new(
          name: @contract_name,
          parent_class: @parent_class,
          properties: @properties,
          constructor: create_fallback_constructor,
          methods: @methods,
          source_file: @file_name
        )
      end

      # -- Import handling --------------------------------------------------

      def skip_runar_import
        start = @pos
        if check(TOK_CONST)
          advance
          if check_ident("runar")
            advance
            if match_tok(TOK_ASSIGN)
              if match_tok(TOK_AT) &&
                 check_ident("import")
                advance
                expect(TOK_LPAREN)
                advance if check(TOK_STRING)
                expect(TOK_RPAREN)
                match_tok(TOK_SEMICOLON)
                return
              end
            end
          end
        end
        @pos = start
        add_error("Expected `const runar = @import(\"runar\");` at the top of the file")
      end

      # -- Contract declaration ---------------------------------------------

      def try_parse_contract_decl
        start = @pos

        expect(TOK_PUB)
        expect(TOK_CONST)
        name_tok = expect(TOK_IDENT)
        unless check(TOK_ASSIGN)
          @pos = start
          return nil
        end
        expect(TOK_ASSIGN)
        unless check(TOK_STRUCT)
          @pos = start
          return nil
        end

        @contract_name = name_tok.value
        @parent_class = "SmartContract"
        @properties = []
        @methods = []
        @constructor_node = nil

        @ctor_loc = loc
        expect(TOK_STRUCT)
        expect(TOK_LBRACE)
        saw_marker = false

        while !check(TOK_RBRACE) && !check(TOK_EOF)
          # pub const Contract = runar.SmartContract;
          if check(TOK_PUB) &&
             peek_at(1).kind == TOK_CONST &&
             peek_at(2).kind == TOK_IDENT &&
             peek_at(2).value == "Contract"
            parse_contract_marker
            saw_marker = true
            next
          end

          # pub fn ...
          if check(TOK_PUB) && peek_at(1).kind == TOK_FN
            method = parse_method(true)
            @methods << method if method
            next
          end

          # fn ...
          if check(TOK_FN)
            method = parse_method(false)
            @methods << method if method
            next
          end

          # field: Type [= init],
          if check(TOK_IDENT)
            @properties << parse_field
            next
          end

          # N-410: any other token is refused, never skipped.
          stray = advance
          @errors << Frontend.lex_error(Frontend.unexpected_struct_body_token_message(stray.value), @file_name, stray.line, stray.col)
        end

        expect(TOK_RBRACE)
        match_tok(TOK_SEMICOLON)
        @errors << Frontend.lex_error(ZIG_MISSING_CONTRACT_MARKER, @file_name, @ctor_loc.line, @ctor_loc.column) unless saw_marker

        # F-213 measure (B) before the recursive walks below (mutation
        # collection, bare-method-call rewriting) recurse on the AST.
        InputLimits.assert_ast_nesting!(
          ContractNode.new(properties: @properties, constructor: @constructor_node, methods: @methods)
        )

        # Collect set of property names mutated in any method body so we can
        # determine readonly flags in stateful contracts (matches TS rule).
        mutated = Set.new
        @methods.each do |m|
          _collect_mutated_properties(m.body, mutated)
        end

        # The initializer of a property the constructor assigns is no
        # longer stripped here. anf_lower.rb now applies that rule to EVERY
        # surface (see _constructor_assigned_properties), keyed on the
        # constructor assignment rather than on a name match, so the Zig
        # surface no longer needs -- and must not keep -- a private copy
        # that only fired when the struct field and the `init` parameter
        # happened to share a name. readonly inference still reads the
        # ORIGINAL initializer, exactly as it did when the strip ran in the
        # same expression.
        #
        # For SmartContract (and UnsafeSmartContract), all properties are
        # readonly. For StatefulSmartContract: readonly iff explicitly marked
        # OR has no initializer AND is not mutated in any method body.
        @properties = @properties.map do |prop|
          had_initializer = !prop.initializer.nil?
          readonly = if @parent_class == "SmartContract" || @parent_class == "UnsafeSmartContract"
                       true
                     elsif prop.readonly
                       true
                     elsif !had_initializer && !mutated.include?(prop.name)
                       true
                     else
                       false
                     end
          PropertyNode.new(
            name: prop.name,
            type: prop.type,
            readonly: readonly,
            initializer: prop.initializer,
            source_location: prop.source_location,
            embed_always: prop.embed_always
          )
        end

        method_names = Set.new(@methods.map(&:name))
        @methods = @methods.map { |m| rewrite_bare_method_calls(m, method_names) }
        if @constructor_node
          @constructor_node = rewrite_bare_method_calls(@constructor_node, method_names)
        end

        contract = ContractNode.new(
          name: @contract_name,
          parent_class: @parent_class,
          properties: @properties,
          constructor: @constructor_node || create_fallback_constructor,
          methods: @methods,
          source_file: @file_name
        )

        contract
      end

      # -- Contract marker: pub const Contract = runar.SmartContract; -------

      def parse_contract_marker
        expect(TOK_PUB)
        expect(TOK_CONST)
        expect(TOK_IDENT)
        expect(TOK_ASSIGN)

        if check_ident("runar")
          advance
          expect(TOK_DOT)
          parent_tok = expect(TOK_IDENT)
          @parent_class = case parent_tok.value
                          when "StatefulSmartContract" then "StatefulSmartContract"
                          when "UnsafeSmartContract"   then "UnsafeSmartContract"
                          else "SmartContract"
                          end
          if @parent_class == "SmartContract" && parent_tok.value != "SmartContract"
            # N-014: an unknown base is refused, never folded to SmartContract.
            @errors << Frontend.lex_error("unknown parent class: '#{parent_tok.value}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract", @file_name, parent_tok.line, parent_tok.col)
          end
        end

        match_tok(TOK_SEMICOLON)
      end

      # -- Field parsing ----------------------------------------------------

      def parse_field
        source_location = loc
        name_tok = expect(TOK_IDENT)
        name = name_tok.value
        expect(TOK_COLON)
        parsed_type = parse_type
        initializer = nil

        if check(TOK_ASSIGN)
          advance
          initializer = parse_expression
        end

        # N-033: fields are separated by `,`; only the last before `}` may omit it.
        expect_list_separator(TOK_RBRACE)

        PropertyNode.new(
          name: name,
          type: parsed_type[:type],
          readonly: parsed_type[:readonly] || false,
          initializer: initializer,
          embed_always: parsed_type[:embed_always] || false,
          source_location: source_location
        )
      end

      # -- Method parsing ---------------------------------------------------

      def parse_method(is_public)
        source_location = loc
        expect(TOK_PUB) if is_public
        expect(TOK_FN)
        name_tok = expect(TOK_IDENT)
        name = name_tok.value
        param_result = parse_param_list

        # N-050: a `pub fn` without a receiver of the contract type is a
        # namespace (static) function, not a contract method. A private one
        # stays a helper (the multi-method golden's computeThreshold), like R9.
        if is_public && param_result[:receiver_name].nil? && name != "init"
          @errors << Diagnostic.new(message: Frontend.static_method_message(name),
                                    severity: Severity::ERROR, loc: source_location)
        end

        # Return type. N-093: `runar.Sighash("FLAGS")` in its place is the
        # native spelling of the `@sighash` directive (natively it is `void`).
        sighash_specs = []
        declared_ret = nil
        if check_ident("runar") && peek_at(1).kind == TOK_DOT &&
           peek_at(2).kind == TOK_IDENT && peek_at(2).value == "Sighash"
          3.times { advance }
          expect(TOK_LPAREN)
          arg = peek
          count = 0
          depth = 0
          until check(TOK_EOF)
            k = peek.kind
            break if k == TOK_RPAREN && depth.zero?

            depth += 1 if k == TOK_LPAREN
            depth -= 1 if k == TOK_RPAREN
            advance
            count += 1
          end
          expect(TOK_RPAREN)
          sighash_specs << (count == 1 && arg.kind == TOK_STRING ? arg.value : nil)
        elsif !check(TOK_LBRACE)
          # N-331 refuses an unknown name. `init` returns the contract struct
          # itself, which is not a type to check. D12 FE-F4: the declared type
          # is kept on the method for the type checker.
          ret_type = parse_type
          unless name == "init"
            Frontend.reject_unknown_return_type(@errors, ret_type[:type], name, source_location, is_public)
            declared_ret = Frontend.declared_return_type(ret_type[:type])
          end
        end

        prev_self_names = @self_names
        prev_stateful_context_names = @stateful_context_names
        @self_names = param_result[:receiver_name] ? Set.new([param_result[:receiver_name]]) : Set.new
        @stateful_context_names = Set.new(param_result[:stateful_context_names])

        if name == "init"
          # N-093: the constructor is not a spending entry point.
          unless sighash_specs.empty?
            @errors << Diagnostic.new(message: SighashDirective.lost_directive_message("@sighash"),
                                      severity: Severity::ERROR, loc: source_location)
          end
          add_error("duplicate constructor") if @constructor_node
          @constructor_node = parse_constructor(source_location, param_result[:params])
          @self_names = prev_self_names
          @stateful_context_names = prev_stateful_context_names
          return nil
        end

        body = parse_block_statements
        @self_names = prev_self_names
        @stateful_context_names = prev_stateful_context_names

        sighash = SighashDirective.resolve_native_sighash(name, is_public, sighash_specs)
        if sighash && sighash[:error]
          @errors << Diagnostic.new(message: sighash[:error], severity: Severity::ERROR, loc: source_location)
        end

        MethodNode.new(
          name: name,
          params: param_result[:params],
          body: body,
          visibility: is_public ? "public" : "private",
          source_location: source_location,
          sighash_type: sighash && sighash[:value],
          return_type: declared_ret
        )
      end

      def parse_constructor(source_location, params)
        body = parse_constructor_body(params)
        MethodNode.new(
          name: "constructor",
          params: params,
          body: body,
          visibility: "public",
          source_location: source_location
        )
      end

      # -- Parameter list ---------------------------------------------------

      def parse_param_list
        expect(TOK_LPAREN)
        params = []
        receiver_name = nil
        stateful_context_names = Set.new
        index = 0

        while !check(TOK_RPAREN) && !check(TOK_EOF)
          param_name_tok = expect(TOK_IDENT)
          param_name = param_name_tok.value
          expect(TOK_COLON)
          parsed_type = parse_param_type
          is_receiver = index == 0 && parsed_type[:raw_name] == @contract_name

          if is_receiver
            receiver_name = param_name
          elsif parsed_type[:raw_name] == "StatefulContext"
            # Zig stateful contracts thread an explicit StatefulContext
            # parameter through every state-mutating method body
            # (e.g. `ctx.txPreimage`, `ctx.addOutput(...)`). The compiler
            # re-injects this context when lowering, so the parameter is
            # dropped from the canonical IR -- matching the Zig compiler's
            # own parse_zig.zig behavior. Recording the binding name lets
            # later passes rewrite `ctx.txPreimage` -> `this.txPreimage`
            # and `ctx.addOutput(...)` -> `this.addOutput(...)`.
            stateful_context_names.add(param_name)
          else
            params << ParamNode.new(name: param_name, type: parsed_type[:type])
          end

          index += 1
          # N-033: parameters are separated by `,` (a trailing one is allowed).
          break unless expect_list_separator(TOK_RPAREN)
        end

        expect(TOK_RPAREN)
        { params: params, receiver_name: receiver_name, stateful_context_names: stateful_context_names }
      end

      def parse_param_type
        # Skip pointer/reference markers: *, &
        while check(TOK_STAR) || check(TOK_AMP)
          advance
        end
        # Skip const keyword
        advance if check(TOK_CONST)
        parse_type
      end

      # -- Type parsing -----------------------------------------------------

      def parse_type
        # Array type: [N]T
        if check(TOK_LBRACKET)
          advance
          size_tok = expect(TOK_NUMBER)
          size = begin
            Integer(size_tok.value, 0)
          rescue ArgumentError
            0
          end
          expect(TOK_RBRACKET)
          element = nested { parse_type }
          return { type: FixedArrayType.new(element: element[:type], length: size), raw_name: element[:raw_name] }
        end

        # runar.TypeName
        if check_ident("runar") && peek_at(1).kind == TOK_DOT
          advance
          expect(TOK_DOT)
          name_tok = expect(TOK_IDENT)
          name = name_tok.value

          # runar.Readonly(T)
          if name == "Readonly" && check(TOK_LPAREN)
            expect(TOK_LPAREN)
            inner = nested { parse_type }
            expect(TOK_RPAREN)
            return inner.merge(readonly: true)
          end

          # N-093: runar.EmbedAlways(T), the native spelling of `@embedAlways`.
          if name == "EmbedAlways" && check(TOK_LPAREN)
            expect(TOK_LPAREN)
            inner = nested { parse_type }
            expect(TOK_RPAREN)
            return inner.merge(embed_always: true)
          end

          mapped = Frontend.map_zig_type(name)
          return { type: Frontend.zig_make_type_node(mapped), raw_name: name }
        end

        # void keyword
        if check(TOK_VOID)
          advance
          return { type: PrimitiveType.new(name: "void"), raw_name: "void" }
        end

        # Plain identifier type
        if check(TOK_IDENT)
          type_loc = loc
          name = advance.value
          if (unsigned = Frontend.unsigned_type_message(name))
            @errors << Diagnostic.new(message: unsigned, severity: Severity::ERROR, loc: type_loc)
            return { type: PrimitiveType.new(name: "bigint"), raw_name: name }
          end
          mapped = Frontend.map_zig_type(name)
          return { type: Frontend.zig_make_type_node(mapped), raw_name: name }
        end

        fallback = advance
        { type: CustomType.new(name: "unknown"), raw_name: fallback.value || "unknown" }
      end

      # -- Block parsing ----------------------------------------------------

      def parse_block_statements
        expect(TOK_LBRACE)
        body = []
        while !check(TOK_RBRACE) && !check(TOK_EOF)
          stmt = parse_statement
          if stmt
            # Merge `var i = 0; while (i < N) : (i += 1) { ... }` into ForStatement
            last_stmt = body.last
            if stmt.is_a?(ForStmt) &&
               stmt.init.is_a?(VariableDeclStmt) &&
               stmt.init.name == WHILE_NO_INIT_PLACEHOLDER &&
               last_stmt.is_a?(VariableDeclStmt) &&
               loop_update_target_name(stmt) == last_stmt.name
              body.pop
              stmt = ForStmt.new(
                init: last_stmt,
                condition: stmt.condition,
                update: stmt.update,
                body: stmt.body,
                source_location: stmt.source_location
              )
            end
            body << stmt
          end
        end
        expect(TOK_RBRACE)
        body
      end

      def loop_update_target_name(stmt)
        return nil unless stmt.is_a?(ForStmt)

        update = stmt.update
        if update.is_a?(AssignmentStmt) && update.target.is_a?(Identifier)
          return update.target.name
        end
        if update.is_a?(ExpressionStmt) && update.expr.is_a?(Identifier)
          return update.expr.name
        end
        nil
      end

      # -- Constructor body -------------------------------------------------

      def parse_constructor_body(params)
        expect(TOK_LBRACE)
        body = [create_super_call(params)]
        found_return_struct = false

        while !check(TOK_RBRACE) && !check(TOK_EOF)
          # return .{ .field = expr, ... };
          if check(TOK_RETURN) &&
             peek_at(1).kind == TOK_DOT &&
             peek_at(2).kind == TOK_LBRACE
            advance # consume 'return'
            body.concat(parse_struct_return_assignments)
            found_return_struct = true
            match_tok(TOK_SEMICOLON)
            next
          end

          stmt = parse_statement
          body << stmt if stmt
        end

        expect(TOK_RBRACE)

        unless found_return_struct
          @properties.each do |prop|
            if params.any? { |p| p.name == prop.name }
              body << create_property_assignment(prop.name, Identifier.new(name: prop.name))
            end
          end
        end

        body
      end

      def parse_struct_return_assignments
        assignments = []
        expect(TOK_DOT)
        expect(TOK_LBRACE)

        while !check(TOK_RBRACE) && !check(TOK_EOF)
          # N-410: Zig requires the leading `.` of a struct-init field.
          unless match_tok(TOK_DOT)
            t = peek
            @errors << Frontend.lex_error(ZIG_STRUCT_INIT_DOT, @file_name, t.line, t.col)
          end
          field_tok = expect(TOK_IDENT)
          expect(TOK_ASSIGN)
          value = parse_expression
          assignments << create_property_assignment(field_tok.value, value)
          # N-033: struct-init fields are separated by `,` (a trailing one is allowed).
          break unless expect_list_separator(TOK_RBRACE)
        end

        expect(TOK_RBRACE)
        assignments
      end

      # -- Statement parsing ------------------------------------------------

      def parse_statement
        nested { parse_statement_inner }
      end

      def parse_statement_inner
        source_location = loc

        # return
        if check(TOK_RETURN)
          advance
          value = nil
          unless check(TOK_SEMICOLON)
            value = parse_expression
          end
          expect(TOK_SEMICOLON)
          return ReturnStmt.new(value: value, source_location: source_location)
        end

        # if
        if check(TOK_IF)
          return parse_if_statement
        end

        # const / var
        if check(TOK_CONST) || check(TOK_VAR)
          return parse_variable_decl
        end

        # _ = expr; (discard). N-053: Zig's discard drops the VALUE, not the
        # evaluation -- a helper called for its asserts must keep them, so
        # `expr` lowers as an expression statement. Only a bare name (the
        # unused-binding idiom `_ = self;` / `_ = param;`) is dropped:
        # reading a name has no effect.
        if check(TOK_IDENT) &&
           peek.value == "_" &&
           peek_at(1).kind == TOK_ASSIGN
          advance
          advance
          expr = parse_expression
          expect(TOK_SEMICOLON)
          return nil if expr.is_a?(Identifier)
          return ExpressionStmt.new(expr: expr, source_location: source_location)
        end

        # while
        if check(TOK_WHILE)
          return parse_while_statement
        end

        # for (unsupported)
        if check(TOK_FOR)
          add_error("Unsupported Zig 'for' syntax -- use 'while' loops instead")
          skip_unsupported_block
          return nil
        end

        # Expression or assignment
        target = parse_expression

        # Simple assignment
        if check(TOK_ASSIGN)
          advance
          value = parse_expression
          expect(TOK_SEMICOLON)
          return AssignmentStmt.new(target: target, value: value, source_location: source_location)
        end

        # Compound assignment
        compound_op = parse_compound_assignment_op
        if compound_op
          rhs = parse_expression
          expect(TOK_SEMICOLON)
          return AssignmentStmt.new(
            target: target,
            value: BinaryExpr.new(op: compound_op, left: target, right: rhs),
            source_location: source_location
          )
        end

        expect(TOK_SEMICOLON)
        ExpressionStmt.new(expr: target, source_location: source_location)
      end

      def parse_variable_decl
        source_location = loc
        is_mutable = check(TOK_VAR)
        advance # consume const or var
        name_tok = expect(TOK_IDENT)
        type_node = nil

        if check(TOK_COLON)
          advance
          type_node = parse_type[:type]
        end

        expect(TOK_ASSIGN)
        init = parse_expression
        expect(TOK_SEMICOLON)

        VariableDeclStmt.new(
          name: name_tok.value,
          type: type_node,
          mutable: is_mutable,
          init: init,
          source_location: source_location
        )
      end

      def parse_if_statement
        source_location = loc
        expect(TOK_IF)
        advance if check(TOK_LPAREN)
        condition = parse_expression
        advance if check(TOK_RPAREN)
        then_branch = parse_block_statements

        else_branch = []
        if check(TOK_ELSE)
          advance
          if check(TOK_IF)
            else_branch = [nested { parse_if_statement }]
          else
            else_branch = parse_block_statements
          end
        end

        IfStmt.new(
          condition: condition,
          then: then_branch,
          else_: else_branch,
          source_location: source_location
        )
      end

      def parse_while_statement
        source_location = loc
        expect(TOK_WHILE)

        # Condition: while (condition)
        advance if check(TOK_LPAREN)
        condition = parse_expression
        advance if check(TOK_RPAREN)

        # Continue expression: : (i += 1)
        if check(TOK_COLON)
          advance
          advance if check(TOK_LPAREN)
          update_target = parse_expression
          compound_op = parse_compound_assignment_op
          if compound_op
            rhs = parse_expression
            update = AssignmentStmt.new(
              target: update_target,
              value: BinaryExpr.new(op: compound_op, left: update_target, right: rhs),
              source_location: source_location
            )
          else
            update = ExpressionStmt.new(expr: update_target, source_location: source_location)
          end
          advance if check(TOK_RPAREN)
        else
          update = ExpressionStmt.new(
            expr: BigIntLiteral.new(value: 0),
            source_location: source_location
          )
        end

        body = parse_block_statements

        ForStmt.new(
          init: VariableDeclStmt.new(
            name: WHILE_NO_INIT_PLACEHOLDER,
            mutable: true,
            init: BigIntLiteral.new(value: 0),
            source_location: source_location
          ),
          condition: condition,
          update: update,
          body: body,
          source_location: source_location
        )
      end

      def parse_compound_assignment_op
        if match_tok(TOK_PLUSEQ) then return "+" end
        if match_tok(TOK_MINUSEQ) then return "-" end
        if match_tok(TOK_STAREQ) then return "*" end
        if match_tok(TOK_SLASHEQ) then return "/" end
        if match_tok(TOK_PERCENTEQ) then return "%" end
        nil
      end

      def skip_unsupported_block
        while !check(TOK_LBRACE) && !check(TOK_SEMICOLON) && !check(TOK_EOF)
          advance
        end

        if check(TOK_SEMICOLON)
          advance
          return
        end

        return unless check(TOK_LBRACE)

        depth = 0
        while !check(TOK_EOF)
          if check(TOK_LBRACE)
            depth += 1
            advance
          elsif check(TOK_RBRACE)
            depth -= 1
            advance
            break if depth <= 0
          else
            advance
          end
        end
      end

      # -- Expression parsing -----------------------------------------------
      # Operator precedence (lowest to highest):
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
      #   unary (! - ~)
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

      # F-0296: Zig gives `&`, `^` and `|` one left-associative level, so an
      # operator that binds tighter here groups differently after one that binds
      # looser. +at+ is the first token of the operand just parsed.
      def check_bitwise_mix(at)
        tok = @tokens[@pos]
        expr = case [@tokens[at - 1].kind, tok&.kind]
               when [TOK_PIPE, TOK_CARET] then "a | b ^ c"
               when [TOK_PIPE, TOK_AMP]   then "a | b & c"
               when [TOK_CARET, TOK_AMP]  then "a ^ b & c"
               else return
               end
        @errors << Frontend.lex_error(Frontend.host_precedence_message(".runar.zig", "Zig", expr),
                                      @file_name, tok.line, tok.col)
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
        at = @pos
        left = parse_equality
        check_bitwise_mix(at)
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
          elsif match_tok(TOK_NOTEQ)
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
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "-", operand: operand, source_location: op_loc)
        end
        if match_tok(TOK_TILDE)
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "~", operand: operand, source_location: op_loc)
        end

        # Zig's `&` is the address-of operator used for slice coercion at
        # call sites like `&.{sig1, sig2}` (an anonymous-struct literal
        # coerced to a slice) and typed forms like `&[_]T{...}`. Slices
        # have no Rúnar IR analogue -- the inner array literal IS the IR
        # node -- so we simply skip the `&` and parse the operand. Recurse
        # into parse_primary directly, mirroring 01-parse-zig.ts and
        # parse_zig.zig: `&.foo()` is not legal Zig and `&` never pairs
        # with a postfix chain in practice.
        if match_tok(TOK_AMP)
          return parse_primary
        end

        expr = parse_primary
        parse_postfix_chain(expr)
      end

      # -- Primary expressions ----------------------------------------------

      def parse_primary
        tok = peek

        # Slice-literal: &.{ ... } -> array literal. Zig coerces an
        # anonymous tuple to []const T via this leading-`&` form (e.g.
        # `&.{ sig1, sig2 }` for runar.checkMultiSig). The `&` carries
        # no Rúnar semantics. `&` is otherwise a binary bitwise-and
        # consumed at expression level and cannot appear at primary
        # position.
        if tok.kind == TOK_AMP && peek_at(1).kind == TOK_DOT && peek_at(2).kind == TOK_LBRACE
          advance # consume &
          advance # consume .
          advance # consume {
          elements = parse_list_elements(TOK_RBRACE)
          expect(TOK_RBRACE)
          return ArrayLiteralExpr.new(elements: elements)
        end

        # Struct literal: .{ ... }
        if tok.kind == TOK_DOT && peek_at(1).kind == TOK_LBRACE
          advance # consume .
          advance # consume {
          elements = parse_list_elements(TOK_RBRACE)
          expect(TOK_RBRACE)
          return ArrayLiteralExpr.new(elements: elements)
        end

        # Number literal
        if tok.kind == TOK_NUMBER
          advance
          val = begin
            Integer(tok.value, 0)
          rescue ArgumentError
            0
          end
          return BigIntLiteral.new(value: val)
        end

        # String literal
        if tok.kind == TOK_STRING
          idx = @pos
          advance
          # N-448: a bare non-empty literal is refused (natively ASCII text, to
          # the compiler hex). Exempt: "", the argument of runar.hexToBytes and
          # the body of runar.asm.
          if !tok.value.empty? && !@bare_literal_ok.include?(idx)
            @errors << Frontend.lex_error(Frontend.zig_bare_string_literal_message(tok.value), @file_name, tok.line, tok.col)
          end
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

        # `[_]T{...}` — typed array literal with inferred length. The
        # element type is parsed and discarded; Rúnar infers element types
        # from the literal contents. The element list is the same `{...}`
        # form used by `.{...}` anon-struct literals. Mirrors
        # 01-parse-zig.ts and parse_zig.zig.
        if tok.kind == TOK_LBRACKET && peek_at(1).kind == TOK_IDENT && peek_at(1).value == "_" && peek_at(2).kind == TOK_RBRACKET
          advance # '['
          advance # '_'
          advance # ']'
          parse_type # discard element type
          expect(TOK_LBRACE)
          elements = parse_list_elements(TOK_RBRACE)
          expect(TOK_RBRACE)
          return ArrayLiteralExpr.new(elements: elements)
        end

        # Array literal: [ ... ]
        if tok.kind == TOK_LBRACKET
          advance
          elements = parse_list_elements(TOK_RBRACKET)
          expect(TOK_RBRACKET)
          return ArrayLiteralExpr.new(elements: elements)
        end

        # Zig @builtins
        if tok.kind == TOK_AT
          advance
          builtin_tok = expect(TOK_IDENT)
          builtin_name = builtin_tok.value

          # @divTrunc(a, b) -> a / b
          # @mod(a, b) -> ((a % b) + b) % b
          # F-0548: every builtin not listed here is refused. @truncate drops
          # high bits and @shlExact / @shrExact trap on lost bits; the script
          # would do neither.
          if %w[divTrunc mod].include?(builtin_name)
            expect(TOK_LPAREN)
            left = parse_expression
            expect(TOK_COMMA)
            calls_before = @call_count
            right = parse_expression
            expect(TOK_RPAREN)
            return BinaryExpr.new(op: "/", left: left, right: right) if builtin_name == "divTrunc"

            # F-0548: Zig's @mod takes the sign of the divisor, OP_MOD that of
            # the dividend. ((a % b) + b) % b is @mod(a, b) for either sign of b.
            if @call_count != calls_before
              add_error("the divisor of @mod must not contain a call or another @mod: assign it to a const first")
              # The divisor is not repeated: refused @mods nested in it would
              # grow the tree exponentially.
              return BinaryExpr.new(op: "%", left: left, right: right)
            end
            @call_count += 1
            copy = -> { Marshal.load(Marshal.dump(right)) }
            inner = BinaryExpr.new(op: "%", left: left, right: copy.call)
            sum = BinaryExpr.new(op: "+", left: inner, right: copy.call)
            return BinaryExpr.new(op: "%", left: sum, right: right)
          end

          # @intCast -- return inner expression
          if builtin_name == "intCast"
            expect(TOK_LPAREN)
            inner = parse_expression
            expect(TOK_RPAREN)
            return inner
          end

          # @as(type, expr) -- skip type, return expr
          if builtin_name == "as"
            expect(TOK_LPAREN)
            parse_type # skip type
            expect(TOK_COMMA)
            inner = parse_expression
            expect(TOK_RPAREN)
            return inner
          end

          # @import -- skip (already handled at top-level)
          if builtin_name == "import"
            expect(TOK_LPAREN)
            parse_expression
            expect(TOK_RPAREN)
            return Identifier.new(name: "__import")
          end

          # Unknown @builtin with args
          if check(TOK_LPAREN)
            advance
            args = []
            args << parse_expression
            while match_tok(TOK_COMMA)
              args << parse_expression
            end
            expect(TOK_RPAREN)
            add_error("Unsupported Zig builtin '@#{builtin_name}'")
            return CallExpr.new(callee: Identifier.new(name: builtin_name), args: args)
          end

          add_error("Unsupported Zig builtin '@#{builtin_name}'")
          return Identifier.new(name: builtin_name)
        end

        # Identifier
        if tok.kind == TOK_IDENT
          advance

          # runar.foo -- strip the runar. prefix
          if tok.value == "runar" && check(TOK_DOT)
            advance # consume .
            builtin_tok = expect(TOK_IDENT)
            builtin_name = builtin_tok.value

            # runar.bytesEq(a, b) -> a === b
            if builtin_name == "bytesEq" && check(TOK_LPAREN)
              advance
              left = parse_expression
              expect(TOK_COMMA)
              right = parse_expression
              expect(TOK_RPAREN)
              return BinaryExpr.new(op: "===", left: left, right: right)
            end

            # runar.hexToBytes("deadbeef") -> ByteString literal "deadbeef".
            # Mirrors 01-parse-zig.ts and parse_zig.zig (N-090).
            if builtin_name == "hexToBytes" && check(TOK_LPAREN)
              advance
              @bare_literal_ok << @pos if check(TOK_STRING) # N-448: the explicit hex spelling
              arg = parse_expression
              expect(TOK_RPAREN)
              return ByteStringLiteral.new(value: arg.value, source_location: arg.source_location) if arg.is_a?(ByteStringLiteral)

              add_error("line #{tok.line}: runar.hexToBytes expects a string literal argument")
              return ByteStringLiteral.new(value: "")
            end

            # N-448: the first argument of runar.asm(...) is an opcode body.
            if builtin_name == "asm" && check(TOK_LPAREN) && @tokens[@pos + 1]&.kind == TOK_STRING
              @bare_literal_ok << (@pos + 1)
            end

            return Identifier.new(name: builtin_name)
          end

          return Identifier.new(name: tok.value, source_location: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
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

      # -- Postfix chain (. [] ()) ------------------------------------------

      # F-026: the elements of a call argument list or array literal up to (not
      # including) +close+. Zig requires `,` between elements (a trailing one is
      # allowed); without it a stray token after a literal used to become an
      # extra element.
      def parse_list_elements(close)
        elements = []
        while !check(close) && !check(TOK_EOF)
          elements << parse_expression
          next if match_tok(TOK_COMMA)

          unless check(close)
            t = peek
            @errors << Frontend.lex_error(ZIG_LIST_COMMA, @file_name, t.line, t.col)
          end
          break
        end
        elements
      end

      # N-033: after a field, parameter or struct-init entry, consume the `,`
      # that separates it from the next one. Reports ZIG_LIST_COMMA at the
      # current token and returns false when that token is neither `,` nor
      # +close+; never consumes +close+.
      def expect_list_separator(close)
        return true if match_tok(TOK_COMMA) || check(close)

        t = peek
        @errors << Frontend.lex_error(ZIG_LIST_COMMA, @file_name, t.line, t.col)
        false
      end

      def parse_postfix_chain(expr)
        loop do
          if check(TOK_LPAREN)
            advance
            args = parse_list_elements(TOK_RPAREN)
            expect(TOK_RPAREN)
            # N-453: the StatefulContext parameter is elided from every
            # method's parameter list, so a `self.helper(ctx, ...)` call drops
            # the bare handle too and the arities agree. Anywhere else
            # (including the output intrinsics) a bare `ctx` stays an
            # identifier and is refused as an undefined variable.
            if expr.is_a?(PropertyAccessExpr) &&
               !%w[txPreimage getStateScript addOutput addRawOutput addDataOutput].include?(expr.property)
              args = args.reject { |a| a.is_a?(Identifier) && @stateful_context_names.include?(a.name) }
            end
            @call_count += 1
            expr = CallExpr.new(callee: expr, args: args)

          elsif check(TOK_DOT)
            advance
            prop = peek.value
            advance
            if expr.is_a?(Identifier) && @self_names.include?(expr.name)
              expr = PropertyAccessExpr.new(property: prop)
            elsif expr.is_a?(Identifier) &&
                  @stateful_context_names.include?(expr.name) &&
                  %w[txPreimage getStateScript addOutput addRawOutput addDataOutput].include?(prop)
              expr = PropertyAccessExpr.new(property: prop)
            else
              expr = MemberExpr.new(object: expr, property: prop)
            end

          elsif check(TOK_LBRACKET)
            advance
            index = parse_expression
            expect(TOK_RBRACKET)
            expr = IndexAccessExpr.new(object: expr, index: index)

          else
            break
          end
        end
        expr
      end

      # -- Helper methods ---------------------------------------------------

      def create_super_call(params)
        ExpressionStmt.new(
          expr: CallExpr.new(
            callee: Identifier.new(name: "super"),
            args: params.map { |p| Identifier.new(name: p.name) }
          ),
          source_location: @ctor_loc
        )
      end

      def create_property_assignment(name, value)
        AssignmentStmt.new(
          target: PropertyAccessExpr.new(property: name),
          value: value,
          source_location: @ctor_loc
        )
      end

      def create_fallback_constructor
        params = @properties
          .select { |p| p.initializer.nil? }
          .map { |p| ParamNode.new(name: p.name, type: p.type) }

        MethodNode.new(
          name: "constructor",
          params: params,
          body: [
            create_super_call(params),
            *params.map { |p| create_property_assignment(p.name, Identifier.new(name: p.name)) }
          ],
          visibility: "public",
          source_location: @ctor_loc
        )
      end

      # -- Bare method call rewriting ---------------------------------------
      # In Zig, methods can be called without `self.` prefix. This rewrites
      # bare calls to contract methods into `this.method(...)` form.

      def rewrite_bare_method_calls(method, method_names)
        scope = Set.new(method.params.map(&:name))
        MethodNode.new(
          name: method.name,
          params: method.params,
          body: rewrite_statements(method.body, method_names, scope),
          visibility: method.visibility,
          source_location: method.source_location,
          sighash_type: method.sighash_type,
          return_type: method.return_type
        )
      end

      def rewrite_statements(stmts, method_names, scope)
        current_scope = Set.new(scope)
        stmts.map do |stmt|
          result = rewrite_statement(stmt, method_names, current_scope)
          current_scope.add(result.name) if result.is_a?(VariableDeclStmt)
          result
        end
      end

      def rewrite_statement(stmt, method_names, scope)
        case stmt
        when VariableDeclStmt
          VariableDeclStmt.new(
            name: stmt.name,
            type: stmt.type,
            mutable: stmt.mutable,
            init: rewrite_expression(stmt.init, method_names, scope),
            source_location: stmt.source_location
          )
        when AssignmentStmt
          AssignmentStmt.new(
            target: rewrite_expression(stmt.target, method_names, scope),
            value: rewrite_expression(stmt.value, method_names, scope),
            source_location: stmt.source_location
          )
        when IfStmt
          IfStmt.new(
            condition: rewrite_expression(stmt.condition, method_names, scope),
            then: rewrite_statements(stmt.then, method_names, Set.new(scope)),
            else_: stmt.else_ ? rewrite_statements(stmt.else_, method_names, Set.new(scope)) : [],
            source_location: stmt.source_location
          )
        when ForStmt
          loop_scope = Set.new(scope)
          init = rewrite_statement(stmt.init, method_names, loop_scope)
          loop_scope.add(init.name) if init.is_a?(VariableDeclStmt)
          ForStmt.new(
            init: init,
            condition: rewrite_expression(stmt.condition, method_names, loop_scope),
            update: rewrite_statement(stmt.update, method_names, loop_scope),
            body: rewrite_statements(stmt.body, method_names, loop_scope),
            source_location: stmt.source_location
          )
        when ReturnStmt
          ReturnStmt.new(
            value: stmt.value ? rewrite_expression(stmt.value, method_names, scope) : nil,
            source_location: stmt.source_location
          )
        when ExpressionStmt
          ExpressionStmt.new(
            expr: rewrite_expression(stmt.expr, method_names, scope),
            source_location: stmt.source_location
          )
        else
          stmt
        end
      end

      def rewrite_expression(expr, method_names, scope)
        case expr
        when CallExpr
          callee = if expr.callee.is_a?(Identifier) &&
                      method_names.include?(expr.callee.name) &&
                      !scope.include?(expr.callee.name)
                    PropertyAccessExpr.new(property: expr.callee.name)
                  else
                    rewrite_expression(expr.callee, method_names, scope)
                  end
          CallExpr.new(
            callee: callee,
            args: expr.args.map { |a| rewrite_expression(a, method_names, scope) }
          )
        when BinaryExpr
          BinaryExpr.new(
            op: expr.op,
            left: rewrite_expression(expr.left, method_names, scope),
            right: rewrite_expression(expr.right, method_names, scope),
            source_location: expr.source_location
          )
        when UnaryExpr
          UnaryExpr.new(
            op: expr.op,
            operand: rewrite_expression(expr.operand, method_names, scope),
            source_location: expr.source_location
          )
        when TernaryExpr
          TernaryExpr.new(
            condition: rewrite_expression(expr.condition, method_names, scope),
            consequent: rewrite_expression(expr.consequent, method_names, scope),
            alternate: rewrite_expression(expr.alternate, method_names, scope)
          )
        when MemberExpr
          MemberExpr.new(
            object: rewrite_expression(expr.object, method_names, scope),
            property: expr.property
          )
        when IndexAccessExpr
          IndexAccessExpr.new(
            object: rewrite_expression(expr.object, method_names, scope),
            index: rewrite_expression(expr.index, method_names, scope)
          )
        when IncrementExpr
          IncrementExpr.new(
            operand: rewrite_expression(expr.operand, method_names, scope),
            prefix: expr.prefix
          )
        when DecrementExpr
          DecrementExpr.new(
            operand: rewrite_expression(expr.operand, method_names, scope),
            prefix: expr.prefix
          )
        when ArrayLiteralExpr
          ArrayLiteralExpr.new(
            elements: expr.elements.map { |e| rewrite_expression(e, method_names, scope) }
          )
        else
          expr
        end
      end

      # -- Mutation detection ---------------------------------------------
      # Walks method bodies to find `self.<prop> = …` writes so we can
      # correctly mark stateful contract fields as mutable.

      def _collect_mutated_properties(body, out)
        (body || []).each { |stmt| _collect_mutated_in_stmt(stmt, out) }
      end

      # The property an assignment target writes: `self.p` and also an
      # indexed write into it, `self.p[i]` or `self.p[i][j]` (F-0132). Only
      # the indexed object is followed; a property read inside an index
      # expression is not a write. nil when the target is no property.
      def _written_property(target)
        node = target
        node = node.object while node.is_a?(IndexAccessExpr)
        node.is_a?(PropertyAccessExpr) ? node.property : nil
      end

      def _collect_mutated_in_stmt(stmt, out)
        case stmt
        when AssignmentStmt
          written = _written_property(stmt.target)
          out.add(written) if written
          _collect_mutated_in_expr(stmt.target, out)
          _collect_mutated_in_expr(stmt.value, out)
        when VariableDeclStmt
          _collect_mutated_in_expr(stmt.init, out)
        when ExpressionStmt
          _collect_mutated_in_expr(stmt.expr, out)
        when ReturnStmt
          _collect_mutated_in_expr(stmt.value, out)
        when IfStmt
          _collect_mutated_in_expr(stmt.condition, out)
          _collect_mutated_properties(stmt.then, out)
          _collect_mutated_properties(stmt.else_, out)
        when ForStmt
          _collect_mutated_in_expr(stmt.init&.init, out)
          _collect_mutated_in_expr(stmt.condition, out)
          _collect_mutated_in_stmt(stmt.update, out)
          _collect_mutated_properties(stmt.body, out)
        end
      end

      def _collect_mutated_in_expr(expr, out)
        return if expr.nil?
        case expr
        when BinaryExpr
          _collect_mutated_in_expr(expr.left, out)
          _collect_mutated_in_expr(expr.right, out)
        when UnaryExpr
          _collect_mutated_in_expr(expr.operand, out)
        when CallExpr
          _collect_mutated_in_expr(expr.callee, out)
          expr.args.each { |a| _collect_mutated_in_expr(a, out) }
        when MemberExpr
          _collect_mutated_in_expr(expr.object, out)
        when TernaryExpr
          _collect_mutated_in_expr(expr.condition, out)
          _collect_mutated_in_expr(expr.consequent, out)
          _collect_mutated_in_expr(expr.alternate, out)
        when IndexAccessExpr
          _collect_mutated_in_expr(expr.object, out)
          _collect_mutated_in_expr(expr.index, out)
        when IncrementExpr, DecrementExpr
          if expr.operand.is_a?(PropertyAccessExpr)
            out.add(expr.operand.property)
          end
          _collect_mutated_in_expr(expr.operand, out)
        when ArrayLiteralExpr
          expr.elements.each { |e| _collect_mutated_in_expr(e, out) }
        end
      end
    end

    # -----------------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------------

    # Parse a Zig-syntax Runar contract (.runar.zig).
    #
    # @param source [String] the source code
    # @param file_name [String] the file name (used in diagnostics)
    # @return [ParseResult]
    def self.parse_zig(source, file_name)
      # F-011: run the parser below and keep its tokenizer's diagnostics.
      # DoS-bound size guard, enforced at every exported parser entry, not
      # just _parse_source. N-136.
      RunarCompiler::Frontend::InputLimits.assert_source_bytes_under_limit(source)
      # X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
      lone_cr = RunarCompiler::Frontend::InputLimits.lone_cr_guard_result(source)
      return lone_cr unless lone_cr.nil?

      lex = []
      Frontend.with_lex_errors(
        InputLimits.with_nesting_limit(file_name) { _parse_zig_tokens(source, file_name, lex) }, lex
      )
    end

    def self._parse_zig_tokens(source, file_name, lex)
      p = ZigParser.new(file_name)
      p.tokens = tokenize_zig(source, lex, file_name)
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

      if p.errors.any?
        return ParseResult.new(contract: contract, errors: p.errors)
      end

      ParseResult.new(contract: contract)
    end
  end
end
