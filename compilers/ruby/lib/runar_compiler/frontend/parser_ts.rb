# frozen_string_literal: true

# TypeScript format parser (.runar.ts) for the Runar compiler.
#
# Ported from compilers/python/runar_compiler/frontend/parser_ts.py.
# Hand-written tokenizer + recursive descent parser for TypeScript-like syntax.

require "set"
require_relative "ast_nodes"
require_relative "diagnostic"
require_relative "parse_result"
require_relative "input_limits"
require_relative "sighash_directive"
require_relative "binding_variant_directive"
require_relative "../codegen/emit"

module RunarCompiler
  module Frontend
    # -----------------------------------------------------------------------
    # Token types (namespaced to avoid collision with other parsers)
    # -----------------------------------------------------------------------

    module TsTokens
      TOK_EOF          = 0
      TOK_IDENT        = 1
      TOK_NUMBER       = 2
      TOK_STRING       = 3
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
      TOK_ASSIGN       = 14
      TOK_EQEQ         = 15  # ==
      TOK_NOTEQ        = 16  # !=
      TOK_LT           = 17
      TOK_LTEQ         = 18
      TOK_GT           = 19
      TOK_GTEQ         = 20
      TOK_PLUS         = 21
      TOK_MINUS        = 22
      TOK_STAR         = 23
      TOK_SLASH        = 24
      TOK_PERCENT      = 25
      TOK_BANG         = 26
      TOK_TILDE        = 27
      TOK_AMP          = 28
      TOK_PIPE         = 29
      TOK_CARET        = 30
      TOK_AMPAMP       = 31  # &&
      TOK_PIPEPIPE     = 32  # ||
      TOK_PLUSEQ       = 33  # +=
      TOK_MINUSEQ      = 34  # -=
      TOK_STAREQ       = 35  # *=
      TOK_SLASHEQ      = 36  # /=
      TOK_PERCENTEQ    = 37  # %=
      TOK_QUESTION     = 38  # ?
      TOK_PLUSPLUS      = 39  # ++
      TOK_MINUSMINUS   = 40  # --
      TOK_EQEQEQ       = 41  # ===
      TOK_NOTEQEQ      = 42  # !==
      TOK_LSHIFT       = 43  # <<
      TOK_RSHIFT       = 44  # >>
      TOK_ARROW        = 45  # =>

      # A single token produced by the tokenizer.
      Token = Struct.new(:kind, :value, :line, :col, :offset, :template, keyword_init: true)
    end

    # -----------------------------------------------------------------------
    # Type mappings
    # -----------------------------------------------------------------------

    TS_TYPE_MAP = {
      "bigint"          => "bigint",
      "boolean"         => "boolean",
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
      "P256Point"       => "P256Point",
      "P384Point"       => "P384Point",
      "void"            => "void",
    }.freeze

    # Map a TypeScript type name to a Runar TypeNode.
    def self.parse_ts_type_name(name)
      if TS_TYPE_MAP.key?(name)
        return PrimitiveType.new(name: TS_TYPE_MAP[name])
      end

      if primitive_type?(name)
        return PrimitiveType.new(name: name)
      end

      return PrimitiveType.new(name: "bigint") if name == "number"

      CustomType.new(name: name)
    end

    # -----------------------------------------------------------------------
    # Tokenizer helpers, operator tables, and tokenizer (namespaced)
    # -----------------------------------------------------------------------

    module TsTokens
      HEX_CHARS = "0123456789abcdefABCDEF"

      module_function

      def ident_start?(ch)
        (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch == "_" || ch == "$"
      end

      def ident_part?(ch)
        ident_start?(ch) || (ch >= "0" && ch <= "9")
      end

      def hex_digit?(ch)
        HEX_CHARS.include?(ch)
      end

      THREE_CHAR_OPS = {
        "===" => TOK_EQEQEQ,
        "!==" => TOK_NOTEQEQ,
      }.freeze

      TWO_CHAR_OPS = {
        "==" => TOK_EQEQ,
        "!=" => TOK_NOTEQ,
        "<=" => TOK_LTEQ,
        ">=" => TOK_GTEQ,
        "+=" => TOK_PLUSEQ,
        "-=" => TOK_MINUSEQ,
        "*=" => TOK_STAREQ,
        "/=" => TOK_SLASHEQ,
        "%=" => TOK_PERCENTEQ,
        "&&" => TOK_AMPAMP,
        "||" => TOK_PIPEPIPE,
        "++" => TOK_PLUSPLUS,
        "--" => TOK_MINUSMINUS,
        "<<" => TOK_LSHIFT,
        ">>" => TOK_RSHIFT,
        "=>" => TOK_ARROW,
      }.freeze

      ONE_CHAR_OPS = {
        "(" => TOK_LPAREN,
        ")" => TOK_RPAREN,
        "[" => TOK_LBRACKET,
        "]" => TOK_RBRACKET,
        "{" => TOK_LBRACE,
        "}" => TOK_RBRACE,
        "," => TOK_COMMA,
        "." => TOK_DOT,
        ":" => TOK_COLON,
        ";" => TOK_SEMICOLON,
        "=" => TOK_ASSIGN,
        "<" => TOK_LT,
        ">" => TOK_GT,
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
      }.freeze

      # Matches the author-facing comment directives (issue #109 @embedAlways,
      # issue #123 @sighash), mirroring the TS reference compiler's
      # +/@embedAlways\b/+ / +/@sighash/+ scans. N-039 (R85): +@sighash+ has no
      # word boundary, so +@sighashSINGLE|FORKID+ / +@sighashType+ are recorded
      # and refused as malformed rather than ignored as prose.
      DIRECTIVE_RE = /@embedAlways\b|@sighash|@bindingVariant/

      # Tokenize a source string into an array of Token structs.
      #
      # Comments are stripped from the token stream, but any comment carrying an
      # +@embedAlways+ / +@sighash+ directive is recorded (with its start line)
      # in the returned +directives+ list so the parser can attach it to the
      # class member it immediately precedes — the TS reference gets this from
      # ts-morph's leading-comment trivia; the Ruby tokenizer discards comments,
      # so we capture directive comments here instead.
      #
      # @param source [String]
      # @return [Array(Array<Token>, Array<Hash>)] tokens and directive records
      def self.tokenize(source, lex = [], file_name = "")
      tokens = []
      directives = []
      optional_chain_seen = false # N-121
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
          c_start = i
          c_line = line
          c_col = col
          while i < n && source[i] != "\n" && source[i] != "\r"
            i += 1
          end
          ctext = source[c_start...i]
          directives << { line: c_line, col: c_col, text: ctext, start: c_start, stop: i } if ctext&.match?(DIRECTIVE_RE)
          next
        end

        # Multi-line comment /* ... */
        if ch == "/" && i + 1 < n && source[i + 1] == "*"
          c_start = i
          c_line = line
          c_col = col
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
            lex << Frontend.lex_error(UNTERMINATED_BLOCK_COMMENT, file_name, c_line, c_col)
            # Reached end without finding */
            i += 1 if i < n
          end
          ctext = source[c_start...i]
          directives << { line: c_line, col: c_col, text: ctext, start: c_start, stop: i } if ctext&.match?(DIRECTIVE_RE)
          next
        end

        start_col = col
        start_off = i

        # Template string literals (backticks)
        if ch == "`"
          tick_line = line
          i += 1
          col += 1
          start = i
          while i < n && source[i] != "`"
            if source[i] == "\\"
              i += 1
              col += 1
            end
            if i < n
              if source[i] == "\n"
                line += 1
                col = 0
              else
                col += 1
              end
              i += 1
            end
          end
          val = source[start...i]
          # F-011: a template literal may span lines; only end of file
          # leaves it unterminated.
          if i < n
            i += 1
            col += 1
          else
            lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, tick_line, start_col)
          end
          tokens << Token.new(kind: TOK_STRING, value: val, line: line, col: start_col, template: true)
          next
        end

        # String literals: single or double quotes
        if ch == "'" || ch == '"'
          quote = ch
          i += 1
          col += 1
          start = i
          # F-011: a literal that reaches an unescaped line break or end of
          # file is unterminated (a backslash before the break continues it).
          while i < n && source[i] != quote && source[i] != "\n" && source[i] != "\r"
            if source[i] == "\\"
              i += 1
              col += 1
            end
            if i < n
              i += 1
              col += 1
            end
          end
          val = source[start...i]
          if i < n && source[i] == quote
            i += 1
            col += 1
          else
            lex << Frontend.lex_error(UNTERMINATED_STRING_LITERAL, file_name, line, start_col)
          end
          tokens << Token.new(kind: TOK_STRING, value: val, line: line, col: start_col)
          next
        end

        # Numbers (F-026): the whole glued [0-9A-Za-z_] run is one TypeScript
        # integer literal, BigInt suffix `n` included.
        if ch >= "0" && ch <= "9"
          stop, num_str, = IntLiteral.lex_number("ts", source, i, lex, file_name, line, start_col)
          col += stop - i
          i = stop
          tokens << Token.new(kind: TOK_NUMBER, value: num_str, line: line, col: start_col, offset: start_off)
          next
        end

        # Identifiers and keywords
        if ident_start?(ch)
          start = i
          while i < n && ident_part?(source[i])
            i += 1
            col += 1
          end
          word = source[start...i]
          tokens << Token.new(kind: TOK_IDENT, value: word, line: line, col: start_col)
          next
        end

        # N-121: `?.` not followed by a decimal digit is optional chaining,
        # which is disallowed. Report the first one; `?` is still lexed below.
        if ch == "?" && !optional_chain_seen && source[i + 1] == "." &&
           !("0".."9").cover?(source[i + 2].to_s)
          optional_chain_seen = true
          lex << Frontend.lex_error(OPTIONAL_CHAINING, file_name, line, start_col)
        end

        # Three-character operators
        if i + 2 < n
          three = source[i, 3]
          three_kind = THREE_CHAR_OPS[three]
          unless three_kind.nil?
            tokens << Token.new(kind: three_kind, value: three, line: line, col: start_col)
            i += 3
            col += 3
            next
          end
        end

        # Two-character operators
        if i + 1 < n
          two = source[i, 2]
          two_kind = TWO_CHAR_OPS[two]
          unless two_kind.nil?
            tokens << Token.new(kind: two_kind, value: two, line: line, col: start_col)
            i += 2
            col += 2
            next
          end
        end

        # Single-character operators
        one_kind = ONE_CHAR_OPS[ch]
        unless one_kind.nil?
          tokens << Token.new(kind: one_kind, value: ch, line: line, col: start_col, offset: start_off)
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

      tokens << Token.new(kind: TOK_EOF, value: "", line: line, col: col)
      [tokens, directives]
    end
    end # module TsTokens

    # -----------------------------------------------------------------------
    # Parser
    # -----------------------------------------------------------------------

    class TsParser
      include InputLimits::NestingCounter

      include TsTokens
      # Re-define token constants directly on the class so that Ruby's lexical
      # constant lookup finds them here instead of identically-named constants
      # that parser_ruby.rb defines at the Frontend module level.
      TsTokens.constants.each { |c| const_set(c, TsTokens.const_get(c)) unless c == :Token }
      Token = TsTokens::Token

      def initialize(file_name)
        @file_name = file_name
        @tokens = []
        @pos = 0
        @errors = []
        # Directive records ({line:, col:, text:}) collected by the tokenizer
        # for every @embedAlways / @sighash comment. Attached to the member
        # each immediately precedes (see gather_member_directives). Set by
        # parse_ts.
        @directives = []
        # N-199: source text and the directive records claimed by methods
        # (non-constructor) and by properties, for report_lost_directives.
        @source = ""
        @method_directives = []
        @property_directives = []
      end

      attr_accessor :tokens, :pos, :errors, :directives, :source

      # -- Error helpers ----------------------------------------------------

      def add_error(msg)
        @errors << Diagnostic.new(message: msg, severity: Severity::ERROR)
      end

      # -- Token helpers ----------------------------------------------------

      def peek
        return @tokens[@pos] if @pos < @tokens.length

        Token.new(kind: TOK_EOF, value: "", line: 0, col: 0)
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

      def expect_ident(value)
        tok = advance
        if tok.kind != TOK_IDENT || tok.value != value
          add_error("line #{tok.line}: expected '#{value}', got #{tok.value.inspect}")
        end
        tok
      end

      # Whether a line break separates the next token from the last one read.
      # F-0218: TypeScript allows none before a postfix `++` / `--` or between
      # `return` and its value; there it ends the statement.
      def on_new_line?
        @pos > 0 && peek.line > @tokens[@pos - 1].line
      end

      def check(kind)
        peek.kind == kind
      end

      def check_ident(value)
        tok = peek
        tok.kind == TOK_IDENT && tok.value == value
      end

      def match(kind)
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

      def skip_semicolons
        advance while check(TOK_SEMICOLON)
      end

      # -- Top-level parsing ------------------------------------------------

      VALID_BASE_CLASSES = %w[SmartContract StatefulSmartContract UnsafeSmartContract].freeze

      def parse_contract
        # N-011: mirror the TS reference (01-parse.ts). Scan EVERY top-level
        # class; only one whose `extends` names a valid base is the contract.
        # Other classes are ignored wherever they sit. Each valid class after
        # the first is an error, and the LAST valid class is the one parsed.
        valid = [] # token index of each valid `class` keyword
        # F-0193: token index just past each valid class's balanced body.
        class_end = {}
        until check(TOK_EOF)
          # Skip import statements
          if check_ident("import")
            skip_import
            next
          end

          decl_loc = loc
          # export class ... / export default class ...
          if check_ident("export")
            advance
            advance if check_ident("default")
            unless check_ident("class")
              # Other export statements -- skip to next semicolon or brace
              skip_statement
              next
            end
          end

          if check_ident("class")
            class_pos = @pos
            advance
            match(TOK_IDENT) # class name
            base = nil
            base = peek.value if match_ident("extends") && check(TOK_IDENT)
            # Skip the rest of the header and the balanced class body.
            skip_statement
            if VALID_BASE_CLASSES.include?(base)
              class_end[class_pos] = @pos
              # The TS reference locates a declaration at its first token
              # (`export` included).
              unless valid.empty?
                @errors << Diagnostic.new(
                  message: "Only one SmartContract subclass is allowed per file",
                  severity: Severity::ERROR,
                  loc: decl_loc
                )
              end
              valid << class_pos
            end
            next
          end

          # Skip anything else at top level
          skip_statement
        end

        if valid.empty?
          @errors << Diagnostic.new(
            message: "No class extending SmartContract, StatefulSmartContract, or UnsafeSmartContract found",
            severity: Severity::ERROR,
            loc: SourceLocation.new(file: @file_name, line: 1, column: 0)
          )
          return nil
        end

        @pos = valid.last
        contract = parse_class
        # F-0193: the member loop must end at the class's own `}`. A member it
        # misread can close the class early and leave later members unread;
        # refuse that instead of compiling without them.
        if @pos != class_end[valid.last]
          tok = peek
          @errors << Diagnostic.new(
            message: "Declaration or statement expected, got '#{tok.value}'",
            severity: Severity::ERROR,
            loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col)
          )
        end
        contract
      end

      # -- Skip helpers -----------------------------------------------------

      def skip_import
        # import ... from '...' ;
        advance # consume 'import'
        until check(TOK_EOF)
          tok = peek
          if tok.kind == TOK_SEMICOLON
            advance
            return
          end
          # Detect end of import by seeing next top-level keyword
          if tok.kind == TOK_IDENT && %w[import export class].include?(tok.value)
            return
          end
          advance
        end
      end

      def skip_statement
        depth = 0
        until check(TOK_EOF)
          tok = peek
          if tok.kind == TOK_LBRACE
            depth += 1
            advance
          elsif tok.kind == TOK_RBRACE
            if depth <= 0
              # F-0037: a `}` that closes nothing. Every caller is the
              # top-level loop, which calls again until the end of the file,
              # so returning here without consuming it looped forever. Refuse
              # it, as the TS tier does, and move on.
              add_error("line #{tok.line}: Declaration or statement expected, got '}'")
              advance
              return
            end

            depth -= 1
            advance
            return if depth == 0
          elsif tok.kind == TOK_SEMICOLON && depth == 0
            advance
            return
          else
            advance
          end
        end
      end

      # -- Class parsing ----------------------------------------------------

      def parse_class
        expect_ident("class")

        name_tok = expect(TOK_IDENT)
        contract_name = name_tok.value

        # extends clause
        parent_class = "SmartContract"
        if match_ident("extends")
          parent_tok = expect(TOK_IDENT)
          parent_class = parent_tok.value
        end

        unless VALID_BASE_CLASSES.include?(parent_class)
          raise "No class extending SmartContract, StatefulSmartContract, or UnsafeSmartContract found"
        end

        lbrace = expect(TOK_LBRACE)

        properties = []
        constructor = nil
        methods = []

        while !check(TOK_RBRACE) && !check(TOK_EOF)
          skip_semicolons
          break if check(TOK_RBRACE) || check(TOK_EOF)

          member = parse_class_member(parent_class)
          next if member.nil?

          if member.is_a?(PropertyNode)
            properties << member
          elsif member.is_a?(MethodNode)
            if member.name == "constructor"
              if constructor
                add_error("duplicate constructor")
              end
              constructor = member
            else
              methods << member
            end
          end
        end

        rbrace = expect(TOK_RBRACE)

        # N-199 (R75): a directive in the class body that no member reads.
        report_lost_directives(lbrace, rbrace)

        if constructor.nil?
          add_error("contract must have a constructor")
          constructor = MethodNode.new(
            name: "constructor",
            params: [],
            body: [],
            visibility: "public",
            source_location: SourceLocation.new(file: @file_name, line: 1, column: 0)
          )
        end

        ContractNode.new(
          name: contract_name,
          parent_class: parent_class,
          properties: properties,
          constructor: constructor,
          methods: methods,
          source_file: @file_name
        )
      end

      # -- Class members ----------------------------------------------------

      def parse_class_member(parent_class)
        location = loc

        # Claim any @embedAlways / @sighash directive comments sitting in the
        # source gap immediately before this member (issue #109 / #123).
        # F-282: the lower bound is the PREVIOUS token's own line (not the
        # previous member's start line), and the upper bound is
        # position-aware (column-checked on the member's own line), so a
        # directive sharing a line with the preceding token is correctly
        # excluded (ts-morph's leading-trivia scan never collects it either —
        # it is that preceding token's trailing trivia), while a directive
        # sharing a NEW line with this member's own declaration is still
        # claimed, and a comment trailing THIS member's own closing brace on
        # that same line is excluded rather than wrongly claimed.
        prev_token_line = @pos > 0 ? @tokens[@pos - 1].line : 0
        member_directives = gather_member_directives(prev_token_line, location.line, location.column)
        embed_always = member_directives.any? { |d| d[:text].match?(/@embedAlways\b/) }
        # Every directive comment is kept (not just the first) so a second
        # `@sighash` on the same member is seen and refused (F-039).
        sighash_texts = member_directives.map { |d| d[:text] }.select { |t| t.match?(/@sighash/) }
        sighash_text = sighash_texts.empty? ? nil : sighash_texts.join("\n")
        # Ports #170: same collection for `@bindingVariant`.
        bv_texts = member_directives.map { |d| d[:text] }.select { |t| t.include?(BindingVariantDirective::MARKER) }
        binding_variant_text = bv_texts.empty? ? nil : bv_texts.join("\n")

        # Collect modifiers: public, private, readonly
        visibility = "private"
        is_readonly = false
        is_static = false

        loop do
          if !is_static && check_ident("static") && @pos + 1 < @tokens.length &&
             @tokens[@pos + 1].kind == TOK_IDENT
            # N-050: `static` used to be read as the member NAME, which
            # skipped the member and refused the contract by accident.
            is_static = true
            advance
          elsif check_ident("public")
            visibility = "public"
            advance
          elsif check_ident("private")
            visibility = "private"
            advance
          elsif check_ident("protected")
            visibility = "private"
            advance
          elsif check_ident("readonly")
            is_readonly = true
            advance
          elsif (check_ident("async") || check_ident("override")) && @pos + 1 < @tokens.length &&
                [TOK_IDENT, TOK_STAR].include?(@tokens[@pos + 1].kind) &&
                @tokens[@pos + 1].line == peek.line
            # F-0193: `async` / `override` do not change a method (the TS
            # reference keeps it; on a line of their own TS reads them as a
            # property name). Read as the member NAME, they sent the
            # member to the skipper, which swallowed every later member.
            advance
          elsif check(TOK_STAR) && @pos + 1 < @tokens.length && @tokens[@pos + 1].kind == TOK_IDENT &&
                @tokens[@pos + 1].line == peek.line
            # F-0193: the generator `*` does not change a method either.
            advance
          else
            break
          end
        end

        # constructor(...) { ... }
        if check_ident("constructor")
          return parse_constructor_method(location)
        end

        # F-0193 / F-0255: a get/set accessor is not a contract method (the TS
        # reference's getMethods() returns none). It is skipped exactly, so it
        # never ends the parse of the members after it. A `public` one is
        # refused: its author means a spending path, which would silently not
        # exist.
        if (check_ident("get") || check_ident("set")) && @pos + 1 < @tokens.length &&
           @tokens[@pos + 1].kind == TOK_IDENT
          advance
          accessor_name = advance.value
          if visibility == "public"
            @errors << Diagnostic.new(message: Frontend.public_accessor_message(accessor_name),
                                      severity: Severity::ERROR, loc: location)
          end
          start = @pos
          skip_accessor_rest(location, accessor_name)
          if visibility != "public" && may_hold_check?(start)
            @errors << Diagnostic.new(message: Frontend.call_in_ignored_member_message("accessor '#{accessor_name}'"),
                                      severity: Severity::ERROR, loc: location)
          end
          return nil
        end

        # name followed by ( means method
        # name followed by : or ; means property
        if peek.kind != TOK_IDENT
          # F-0193: a member that does not start with a name (a string,
          # number or computed name, a stray token) is refused. Skipping it
          # silently one token at a time let its `}` end the class.
          tok = advance
          # F-0176: a quoted, numeric or computed name gets the shared
          # sentence (the TS and Go tiers used to accept such a property).
          message = if [TOK_STRING, TOK_NUMBER, TOK_LBRACKET].include?(tok.kind)
                      Frontend::NON_IDENTIFIER_MEMBER_NAME
                    else
                      Frontend.unsupported_member_message(tok.value)
                    end
          @errors << Diagnostic.new(message: message,
                                    severity: Severity::ERROR, loc: location)
          return nil
        end

        name_tok = advance
        member_name = name_tok.value

        # Method: name(...)
        if check(TOK_LPAREN)
          if is_static
            # N-050: a static method is not a contract method.
            @errors << Diagnostic.new(message: Frontend.static_method_message(member_name),
                                      severity: Severity::ERROR, loc: location)
          end
          @method_directives.concat(member_directives)
          return parse_method(member_name, visibility, location, sighash_text, binding_variant_text)
        end

        # F-0193: `x?: T` and `x!: T` are the property `x: T`, as in TS.
        if (check(TOK_QUESTION) || check(TOK_BANG)) && @pos + 1 < @tokens.length &&
           @tokens[@pos + 1].kind == TOK_COLON
          advance
        end

        # Property: name: Type (possibly with ; at end)
        if check(TOK_COLON)
          advance # consume :
          type_node = parse_type

          # Parse optional initializer: = value
          initializer = nil
          start = @pos
          if check(TOK_ASSIGN)
            advance # consume '='
            initializer = parse_expression
          end

          if is_static && may_hold_check?(start)
            @errors << Diagnostic.new(message: Frontend.call_in_ignored_member_message("static property '#{member_name}'"),
                                      severity: Severity::ERROR, loc: location)
          end
          skip_semicolons

          # Not a method: keep the pre-N-050 handling of a static member
          # (dropped), but parsed exactly (F-0193).
          return nil if is_static

          @property_directives.concat(member_directives)
          return PropertyNode.new(
            name: member_name,
            type: type_node,
            readonly: is_readonly,
            initializer: initializer,
            source_location: location,
            embed_always: embed_always
          )
        end

        # Property with no type annotation (just name;)
        if check(TOK_SEMICOLON)
          advance
          add_error("property '#{member_name}' must have an explicit type annotation")
          @property_directives.concat(member_directives)
          return PropertyNode.new(
            name: member_name,
            type: CustomType.new(name: "unknown"),
            readonly: is_readonly,
            source_location: location,
            embed_always: embed_always
          )
        end

        # F-0193: property with no type annotation and an initializer
        # (`x = 1n`, with or without `;`). Refused, as in TS; parsed exactly so
        # a missing `;` does not take the next member with it.
        if check(TOK_ASSIGN)
          advance
          initializer = parse_expression
          skip_semicolons
          @errors << Diagnostic.new(message: "property '#{member_name}' must have an explicit type annotation",
                                    severity: Severity::ERROR, loc: location)
          @property_directives.concat(member_directives)
          return PropertyNode.new(
            name: member_name,
            type: CustomType.new(name: "unknown"),
            readonly: is_readonly,
            initializer: initializer,
            source_location: location,
            embed_always: embed_always
          )
        end

        # F-0193: any other member shape is refused, and the skip after it
        # stops at the end of that one member.
        @errors << Diagnostic.new(message: Frontend.unsupported_member_message(member_name),
                                  severity: Severity::ERROR, loc: location)
        skip_to_next_member
        nil
      end

      # The tokens after which a <tt>(</tt> groups or belongs to a statement.
      BEFORE_GROUPING = [
        TOK_LPAREN, TOK_LBRACE, TOK_LBRACKET, TOK_SEMICOLON, TOK_COMMA, TOK_COLON, TOK_QUESTION, TOK_ARROW,
        TOK_ASSIGN, TOK_PLUSEQ, TOK_MINUSEQ, TOK_STAREQ, TOK_PERCENTEQ,
        TOK_EQEQ, TOK_NOTEQ, TOK_EQEQEQ, TOK_NOTEQEQ, TOK_LT, TOK_LTEQ, TOK_GTEQ, TOK_LSHIFT,
        TOK_PLUS, TOK_MINUS, TOK_STAR, TOK_PERCENT, TOK_TILDE, TOK_AMP, TOK_PIPE, TOK_CARET, TOK_AMPAMP, TOK_PIPEPIPE
      ].freeze
      BEFORE_GROUPING_WORDS = %w[if for while switch catch return typeof void].freeze

      # Whether the tokens from +start+ to the current one are not provably free of
      # a call, +new+ and +throw+: only a <tt>(</tt> after a token no callee ends
      # with passes. A template or a regular expression (any <tt>/</tt>) can hide a call.
      def may_hold_check?(start)
        grouping = true
        type_args = false
        after_dot = false
        @tokens[start...@pos].each do |tok|
          word = tok.kind == TOK_IDENT && !after_dot ? tok.value : ""
          return true if (tok.kind == TOK_LPAREN && !grouping) || [TOK_SLASH, TOK_SLASHEQ].include?(tok.kind) ||
                         %w[new throw].include?(word) || tok.template

          if [TOK_GT, TOK_RSHIFT].include?(tok.kind)
            grouping = !type_args # `f<T>(`
          elsif tok.kind != TOK_BANG # `f!(` calls, `= !(` does not
            grouping = BEFORE_GROUPING.include?(tok.kind) || BEFORE_GROUPING_WORDS.include?(word)
          end
          type_args ||= [TOK_LT, TOK_LSHIFT].include?(tok.kind)
          after_dot = tok.kind == TOK_DOT
        end
        false
      end

      # Skip one bracket group of a get/set accessor; the current token is its
      # opener. F-0193: `public` / `private` / `protected` followed by a name
      # or `*` inside it starts a class member (class bodies are strict code,
      # where those words are reserved), so the accessor was not closed before
      # it. That is refused: skipping it would drop the member.
      def skip_balanced
        depth = 0
        until check(TOK_EOF)
          tok = peek
          kind = tok.kind
          if kind == TOK_IDENT && %w[public private protected].include?(tok.value) &&
             @pos + 1 < @tokens.length && [TOK_IDENT, TOK_STAR].include?(@tokens[@pos + 1].kind)
            @errors << Diagnostic.new(message: Frontend.member_in_accessor_message(tok.value),
                                      severity: Severity::ERROR,
                                      loc: SourceLocation.new(file: @file_name, line: tok.line, column: tok.col))
          end
          if [TOK_LPAREN, TOK_LBRACKET, TOK_LBRACE].include?(kind)
            depth += 1
          elsif [TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE].include?(kind)
            depth -= 1
            if depth <= 0
              advance
              return
            end
          end
          advance
        end
      end

      # F-0193: words that can stand before a type (so a `{` after them opens
      # an object type); any other identifier can end one.
      TYPE_PREFIX_WORDS = %w[keyof typeof readonly unique infer asserts is extends new abstract].freeze

      # F-0193: can +tok+ be the last token of a TypeScript type?
      def ends_type?(tok)
        return !TYPE_PREFIX_WORDS.include?(tok.value) if tok.kind == TOK_IDENT

        [TOK_RPAREN, TOK_RBRACKET, TOK_GT, TOK_RSHIFT, TOK_RBRACE, TOK_STRING, TOK_NUMBER].include?(tok.kind)
      end

      # F-0193: skip a get/set accessor after its name: the parameter list, an
      # optional return type, and one body, a `;`, or nothing at a line break
      # (ASI) or before the class's `}`.
      #
      # The return-type scan stops at the first token no type can take after
      # the one before it: a `{` after a token that can end a type is the body;
      # a token on a later line, or an identifier right after a type, starts
      # the next member. A `{` after anything else (`:`, `|`, `&`, `=>`, `<`,
      # `,`, `?`, `(`, `keyof`, `is`, `readonly`, ...) opens an object type.
      # Whatever it cannot place is refused, never skipped silently.
      def skip_accessor_rest(location, name)
        unless check(TOK_LPAREN)
          @errors << Diagnostic.new(message: Frontend.unsupported_member_message(name),
                                    severity: Severity::ERROR, loc: location)
          skip_to_next_member
          return
        end
        skip_balanced
        prev = @tokens[@pos - 1]
        if check(TOK_COLON)
          prev = advance
          until check(TOK_EOF)
            tok = peek
            kind = tok.kind
            if ends_type?(prev) &&
               ((tok.line > prev.line && ![TOK_PIPE, TOK_AMP].include?(kind)) ||
                (kind == TOK_IDENT && !%w[is extends].include?(tok.value)))
              break
            end

            if [TOK_LPAREN, TOK_LBRACKET].include?(kind)
              skip_balanced
              prev = @tokens[@pos - 1]
            elsif kind == TOK_LBRACE
              break if ends_type?(prev)

              skip_balanced
              prev = @tokens[@pos - 1]
            elsif [TOK_SEMICOLON, TOK_RBRACE].include?(kind)
              break
            else
              prev = advance
            end
          end
        end
        tok = peek
        if tok.kind == TOK_LBRACE && ends_type?(prev)
          skip_balanced
          if check(TOK_LBRACE)
            @errors << Diagnostic.new(message: Frontend.unsupported_member_message(name),
                                      severity: Severity::ERROR, loc: location)
          end
        elsif tok.kind == TOK_SEMICOLON
          advance
        elsif ends_type?(prev) && (tok.line > prev.line || tok.kind == TOK_RBRACE)
          # A body-less accessor ended by a line break or the class's `}`.
          nil
        else
          @errors << Diagnostic.new(message: Frontend.unsupported_member_message(name),
                                    severity: Severity::ERROR, loc: location)
          skip_to_next_member
        end
      end

      # N-199 (user decision R75): refuse a `@sighash` / `@embedAlways` marker
      # inside the contract class braces that is not in a comment claimed as
      # leading trivia by a member of the kind that reads it (`@sighash` by a
      # method, `@embedAlways` by a property). A comment sharing a line with the
      # preceding token is never claimed (F-282), so such a directive used to
      # be dropped silently. The raw body text is scanned with the same marker
      # rules as the non-TS guard; text outside the class braces is prose.
      # Located at the marker's `@` (1-based line, 0-based column, as TS's
      # locFromPos). Mirrors reportLostDirectives in the TS reference.
      def report_lost_directives(lbrace, rbrace)
        return if lbrace.offset.nil? || rbrace.offset.nil? || rbrace.offset <= lbrace.offset

        body_start = lbrace.offset + 1
        body = @source[body_start...rbrace.offset]
        lost = []
        [[/@sighash/, "@sighash", @method_directives],
         [/@bindingVariant/, "@bindingVariant", @method_directives],
         [/@embedAlways\b/, "@embedAlways", @property_directives]].each do |re, directive, claimed|
          body.scan(re) do
            pos = body_start + Regexp.last_match.begin(0)
            next if claimed.any? { |d| d[:start] <= pos && pos < d[:stop] }

            lost << [pos, directive]
          end
        end
        lost.sort_by(&:first).each do |pos, directive|
          before = @source[0...pos]
          line = before.count("\n") + 1
          col = pos - ((before.rindex(/[\n\r]/) || -1) + 1)
          @errors << Diagnostic.new(message: SighashDirective.lost_directive_message(directive),
                                    severity: Severity::ERROR,
                                    loc: SourceLocation.new(file: @file_name, line: line, column: col))
        end
      end

      # Return the directive records that attach to the member whose first
      # token starts at +(member_line, member_col)+: those strictly after the
      # PREVIOUS token's own line (+after_line+ — a directive sharing that
      # token's line is its trailing trivia, never claimed) and strictly
      # before this member's own first token (on an earlier line, or on
      # +member_line+ at a column before +member_col+ — a directive on the
      # member's own line but AFTER its first token is instead that member's
      # own trailing trivia). Mirrors ts-morph's position-aware leading-trivia
      # scan (F-282); each member computes its own window from real token
      # positions, so adjacent members' windows cannot overlap and no claimed-
      # once cursor is needed.
      def gather_member_directives(after_line, member_line, member_col)
        @directives.select do |d|
          after_prev_token = d[:line] > after_line
          before_member = d[:line] < member_line || (d[:line] == member_line && d[:col] < member_col)
          after_prev_token && before_member
        end
      end

      def skip_to_next_member
        depth = 0
        until check(TOK_EOF)
          tok = peek
          if tok.kind == TOK_LBRACE
            depth += 1
            advance
          elsif tok.kind == TOK_RBRACE
            return if depth <= 0

            depth -= 1
            advance
            # F-0193: the `}` that ends this member's body ends the member.
            # Running on to the next depth-0 `;` swallowed every later member.
            return if depth.zero?
          elsif tok.kind == TOK_SEMICOLON && depth == 0
            advance
            return
          else
            advance
          end
        end
      end

      # -- Constructor ------------------------------------------------------

      def parse_constructor_method(location)
        expect_ident("constructor")
        params = parse_params

        # Skip optional return type annotation
        if check(TOK_COLON)
          advance
          parse_type
        end

        body = parse_block

        MethodNode.new(
          name: "constructor",
          params: params,
          body: body,
          visibility: "public",
          source_location: location
        )
      end

      # -- Methods ----------------------------------------------------------

      def parse_method(name, visibility, location, sighash_text = nil, binding_variant_text = nil)
        params = parse_params

        # Optional return type annotation. N-331 refuses an unknown name; D12
        # FE-F4 keeps the declared type on the method for the type checker.
        declared_ret = nil
        if check(TOK_COLON)
          advance
          ret_type = parse_type
          Frontend.reject_unknown_return_type(@errors, ret_type, name, location, visibility == "public")
          declared_ret = Frontend.declared_return_type(ret_type)
        end

        body = parse_block

        # Issue #123: `/** @sighash <FLAGS> */` directive -> per-method sighash
        # type. Only public methods are spending entry points, so a directive on
        # a private helper is meaningless (error). Malformed flag lists error too.
        sighash_type = parse_sighash_on_method(name, visibility, sighash_text, location)
        # `/** @bindingVariant <lowS|all> */` -> per-method binding construction (ports #170).
        binding_variant = parse_binding_variant_on_method(name, visibility, binding_variant_text, location)

        MethodNode.new(
          name: name,
          params: params,
          body: body,
          visibility: visibility,
          source_location: location,
          sighash_type: sighash_type,
          binding_variant: binding_variant,
          return_type: declared_ret
        )
      end

      # Resolve a method's `@bindingVariant` directive text, with the same
      # fail-closed rules as +parse_sighash_on_method+. nil when there is no
      # directive. Mirrors the TS parseBindingVariantOnMethod.
      def parse_binding_variant_on_method(name, visibility, text, location)
        return nil if text.nil?

        result = BindingVariantDirective.extract_binding_variant_directive(text)
        return nil if result.nil?

        if visibility != "public"
          @errors << Diagnostic.new(message: "@bindingVariant directive on non-public method '#{name}' has no effect — " \
                                             "only public methods are spending entry points",
                                    severity: Severity::ERROR, loc: location)
          return nil
        end
        if result.key?(:error)
          @errors << Diagnostic.new(message: "Method '#{name}': #{result[:error]}",
                                    severity: Severity::ERROR, loc: location)
          return nil
        end
        result[:value]
      end

      # Resolve a method's `@sighash` directive text to a numeric sighash type,
      # or nil when there is no directive. Pushes a parse error for a directive
      # on a non-public method or for a malformed flag list.
      def parse_sighash_on_method(name, visibility, sighash_text, location)
        return nil if sighash_text.nil?

        # N-039 (R88a): located at the method declaration, like the TS reference.
        if visibility != "public"
          @errors << Diagnostic.new(message: "@sighash directive on non-public method '#{name}' has no effect — " \
                                             "only public methods are spending entry points",
                                    severity: Severity::ERROR, loc: location)
          return nil
        end

        # Non-nil: the caller only passes text carrying a marker. A malformed or
        # duplicated directive comes back as an error, never as "no directive".
        result = SighashDirective.extract_sighash_directive(sighash_text)
        result = { error: SighashDirective::SIGHASH_MALFORMED_ERROR } if result.nil?

        if result.key?(:error)
          @errors << Diagnostic.new(message: "Method '#{name}': #{result[:error]}",
                                    severity: Severity::ERROR, loc: location)
          return nil
        end
        result[:value]
      end

      # -- Parameters -------------------------------------------------------

      def parse_params
        expect(TOK_LPAREN)
        params = []

        while !check(TOK_RPAREN) && !check(TOK_EOF)
          # F-0108: constructor parameter properties (`public x: T`,
          # `readonly x: T`, ...) and optional `x?: T` used to be accepted
          # with the modifier / `?` silently dropped. spec/grammar.md §7
          # allows only `Identifier ':' Type`, so refuse them.
          modifiers = []
          while peek.kind == TOK_IDENT && %w[public private protected readonly].include?(peek.value)
            modifiers << advance.value
          end

          name_tok = expect(TOK_IDENT)
          param_name = name_tok.value

          if param_name == "this"
            # F-0108: a TS `this: T` parameter is not a real argument; it
            # used to become an ABI parameter named `this`.
            add_error("line #{name_tok.line}: 'this' parameter is not supported in Rúnar contracts")
          end

          unless modifiers.empty?
            add_error("line #{name_tok.line}: parameter '#{param_name}': parameter modifiers " \
                      "(#{modifiers.join(' ')}) are not supported in Rúnar contracts; " \
                      "declare the property and assign it in the constructor")
          end

          if match(TOK_QUESTION)
            add_error("line #{name_tok.line}: parameter '#{param_name}': optional parameters ('?') " \
                      "are not supported in Rúnar contracts")
          end

          typ = nil
          if match(TOK_COLON)
            typ = parse_type
          end

          if typ.nil?
            add_error("parameter '#{param_name}' must have an explicit type annotation")
            typ = CustomType.new(name: "unknown")
          end

          params << ParamNode.new(name: param_name, type: typ)

          break unless match(TOK_COMMA)
        end

        expect(TOK_RPAREN)
        params
      end

      # -- Type parsing -----------------------------------------------------

      def parse_type
        tok = peek

        if tok.kind != TOK_IDENT
          add_error("line #{tok.line}: expected type name, got #{tok.value.inspect}")
          advance
          return CustomType.new(name: "unknown")
        end

        name = tok.value
        advance

        # FixedArray<T, N>
        if name == "FixedArray"
          if match(TOK_LT)
            elem_type = nested { parse_type }
            expect(TOK_COMMA)
            size_tok = expect(TOK_NUMBER)
            # N-120: the TS reference reads the size with parseInt(text, 10),
            # which refuses a 0x/0o/0b spelling.
            raw = if size_tok.kind == TOK_NUMBER && size_tok.offset
                    @source[size_tok.offset...IntLiteral.scan_number_end(@source, size_tok.offset)]
                  else
                    ""
                  end
            # N-307: so is a bigint suffix (`2n`) or a separator (`1_0`).
            if raw.match?(/\A0[xXoObB]/) || raw.include?("_") || raw.end_with?("n")
              add_error("line #{size_tok.line}: FixedArray size must be a positive integer literal, got '#{raw}'")
              expect(TOK_GT)
              return CustomType.new(name: name)
            end
            size = begin
              Integer(size_tok.value, 0)
            rescue ArgumentError
              add_error("line #{size_tok.line}: FixedArray size must be a non-negative integer literal")
              0
            end
            expect(TOK_GT)
            return FixedArrayType.new(element: elem_type, length: size)
          end
          return CustomType.new(name: name)
        end

        # Generic types we don't support -- skip type args. F-0037: a TypeScript
        # keyword type takes no type arguments, so the `<` after one is the
        # less-than operator (`a as bigint < b` is `(a as bigint) < b`).
        # Nor does a `<` on a later line open type arguments (TypeScript's rule).
        if check(TOK_LT) && !TS_KEYWORD_TYPES.include?(name) && peek.line == tok.line
          skip_type_args
        end

        # Array type: bigint[] etc.
        if check(TOK_LBRACKET) && peek_next_kind == TOK_RBRACKET
          advance # [
          advance # ]
          # Treat T[] as unknown, we only support FixedArray
          add_error("use FixedArray<T, N> instead of #{name}[]")
        end

        # `number` is not a Runar type (R-301). parse_ts_type_name maps it onto
        # bigint, which is the right lowering but the wrong silence: a contract
        # declaring `x: number` compiled to the same script as `x: bigint` with
        # nothing said. The go and rust tiers have always refused it here. The
        # mapping stays so the rest of the parse continues on a sane node.
        add_error("'number' type is not allowed in Runar contracts; use 'bigint' instead") if name == "number"

        Frontend.parse_ts_type_name(name)
      end

      # F-0037: TypeScript keyword and literal types. None takes type
      # arguments, so a `<` after one is the less-than operator. Measured
      # against the TS tier: `a as K < b` compiles to `a < b` for each (and
      # `number` is refused, N-359).
      TS_KEYWORD_TYPES = %w[
        bigint boolean number string any unknown never void
        object symbol undefined null this true false
      ].freeze

      # F-0037: type operators that precede a type inside a type argument list.
      TS_TYPE_PREFIX_OPERATORS = %w[typeof keyof readonly unique infer].freeze

      TYPE_ARG_CLOSERS = { TOK_LPAREN => TOK_RPAREN, TOK_LBRACKET => TOK_RBRACKET, TOK_LBRACE => TOK_RBRACE }.freeze
      TYPE_ARG_GROUP_TOKENS = [
        TOK_IDENT, TOK_NUMBER, TOK_STRING, TOK_COMMA, TOK_DOT, TOK_PIPE,
        TOK_AMP, TOK_COLON, TOK_QUESTION, TOK_ARROW, TOK_LT, TOK_GT
      ].freeze

      # Skip a <...> type argument list.
      #
      # F-0037: the skip is bounded by the shape of a type list. It used to
      # count only `<` and `>`, so `a as Foo < b; assert(...); c > d` deleted
      # every token up to the next `>`, statements included. Now a token that
      # cannot continue a type list is an error and is not consumed:
      #   - outside brackets, two operands may not be adjacent, and `(` or `{`
      #     may not follow an operand (no call, no next statement);
      #   - `(...)` holds no nested `(`, and no bracket group holds a `(`;
      #   - `;` is legal only directly inside `{...}`; brackets must balance;
      #   - no operator, `=`, `>>` or `>=` anywhere.
      def skip_type_args
        return unless match(TOK_LT)

        angle = 1
        groups = []
        operand = false
        while angle > 0
          tok = peek
          k = tok.kind
          ok = true
          if !groups.empty?
            if [TOK_LBRACKET, TOK_LBRACE].include?(k)
              groups.push(k)
            elsif [TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE].include?(k)
              ok = k == TYPE_ARG_CLOSERS[groups.pop]
              operand = true
            elsif k == TOK_SEMICOLON
              ok = groups.last == TOK_LBRACE
            else
              ok = TYPE_ARG_GROUP_TOKENS.include?(k)
            end
          elsif [TOK_IDENT, TOK_NUMBER, TOK_STRING].include?(k)
            ok = !operand
            operand = !(k == TOK_IDENT && TS_TYPE_PREFIX_OPERATORS.include?(tok.value))
          elsif [TOK_LPAREN, TOK_LBRACE].include?(k)
            ok = !operand
            groups.push(k)
          elsif k == TOK_LBRACKET
            groups.push(k)
          elsif k == TOK_LT
            ok = operand
            angle += 1
            operand = false
          elsif k == TOK_GT
            ok = operand
            angle -= 1
          elsif [TOK_COMMA, TOK_PIPE, TOK_AMP, TOK_DOT, TOK_ARROW].include?(k)
            ok = operand
            operand = false
          else
            ok = false
          end
          unless ok
            add_error("line #{tok.line}: '>' expected to close the type argument list, got #{tok.value.inspect}")
            return
          end
          advance
        end
      end

      def peek_next_kind
        return @tokens[@pos + 1].kind if @pos + 1 < @tokens.length

        TOK_EOF
      end

      # -- Block parsing ----------------------------------------------------

      def parse_block
        expect(TOK_LBRACE)
        stmts = []

        while !check(TOK_RBRACE) && !check(TOK_EOF)
          # F-064: a stray `;` is an EmptyStatement, refused by
          # parse_statement -- no longer swallowed here.
          stmt = parse_statement
          stmts << stmt unless stmt.nil?
        end

        expect(TOK_RBRACE)
        stmts
      end

      # -- Statement parsing ------------------------------------------------

      # F-064: statement keywords the TS reference refuses, mapped to the
      # ts.SyntaxKind name its "Unsupported statement kind" diagnostic reports.
      UNSUPPORTED_STATEMENT_KEYWORDS = {
        "while" => "WhileStatement",
        "do" => "DoStatement",
        "switch" => "SwitchStatement",
        "try" => "TryStatement",
        "throw" => "ThrowStatement",
        "debugger" => "DebuggerStatement",
        "with" => "WithStatement",
        "class" => "ClassDeclaration",
        "function" => "FunctionDeclaration",
        "break" => "BreakStatement",
        "continue" => "ContinueStatement",
      }.freeze

      def parse_statement
        nested { parse_statement_inner }
      end

      def parse_statement_inner
        location = loc
        tok = peek

        # F-064: refuse every statement kind outside spec/grammar.md §9 with
        # the TS reference's diagnostic instead of falling through to the
        # expression parser (or silently skipping a `;`).
        unsupported = unsupported_statement_kind
        unless unsupported.nil?
          @errors << Diagnostic.new(
            message: "Unsupported statement kind: #{unsupported}",
            severity: Severity::ERROR,
            loc: location
          )
          skip_unsupported_statement
          return nil
        end

        # Variable declarations: const, let, var (N-054: `var` is a mutable `let`)
        if tok.kind == TOK_IDENT && (tok.value == "const" || tok.value == "let" || tok.value == "var")
          return parse_variable_decl(location)
        end

        # If statement
        if tok.kind == TOK_IDENT && tok.value == "if"
          return parse_if(location)
        end

        # For statement
        if tok.kind == TOK_IDENT && tok.value == "for"
          return parse_for(location)
        end

        # Return statement
        if tok.kind == TOK_IDENT && tok.value == "return"
          return parse_return(location)
        end

        # Expression statement (including assignments and calls)
        parse_expression_statement(location)
      end

      # The ts.SyntaxKind name of an unsupported statement starting here.
      def unsupported_statement_kind
        tok = peek
        return "EmptyStatement" if tok.kind == TOK_SEMICOLON
        return "Block" if tok.kind == TOK_LBRACE
        return nil unless tok.kind == TOK_IDENT
        return UNSUPPORTED_STATEMENT_KEYWORDS[tok.value] if UNSUPPORTED_STATEMENT_KEYWORDS.key?(tok.value)
        return "LabeledStatement" if peek_next_kind == TOK_COLON

        if tok.value == "for"
          # for (const|let <name> in|of ...)
          ahead = @tokens[(@pos + 1), 4] || []
          if ahead.length == 4 && ahead[0].kind == TOK_LPAREN &&
             ahead[1].kind == TOK_IDENT && %w[const let var].include?(ahead[1].value) &&
             ahead[2].kind == TOK_IDENT &&
             ahead[3].kind == TOK_IDENT && %w[in of].include?(ahead[3].value)
            return ahead[3].value == "in" ? "ForInStatement" : "ForOfStatement"
          end
        end
        nil
      end

      # Consume a refused statement: tokens up to a `;` or a closing brace at
      # nesting depth 0, stopping before a `}` that closes the enclosing block.
      def skip_unsupported_statement
        depth = 0
        until check(TOK_EOF)
          tok = peek
          if [TOK_LBRACE, TOK_LPAREN, TOK_LBRACKET].include?(tok.kind)
            depth += 1
          elsif [TOK_RBRACE, TOK_RPAREN, TOK_RBRACKET].include?(tok.kind)
            return if depth.zero?

            depth -= 1
            advance
            return if depth.zero? && tok.kind == TOK_RBRACE

            next
          elsif tok.kind == TOK_SEMICOLON && depth.zero?
            advance
            return
          end
          advance
        end
      end

      def parse_variable_decl(location)
        keyword = advance # const, let or var
        is_mutable = keyword.value != "const" # N-054: `var` is a mutable `let`

        name_tok = expect(TOK_IDENT)
        var_name = name_tok.value

        type_node = nil
        if match(TOK_COLON)
          type_node = parse_type
        end

        init = nil
        if match(TOK_ASSIGN)
          init = parse_expression
        end

        if init.nil?
          # F-0260: refused (spec/grammar.md requires an initializer); the
          # zero placeholder only keeps the AST well-formed after the error.
          @errors << Diagnostic.new(message: Frontend.missing_initializer_message(var_name),
                                    severity: Severity::ERROR, loc: location)
          init = BigIntLiteral.new(value: 0)
        end

        match(TOK_SEMICOLON) # F-064: one terminator; a second `;` is an EmptyStatement

        VariableDeclStmt.new(
          name: var_name,
          type: type_node,
          mutable: is_mutable,
          init: init,
          source_location: location
        )
      end

      def parse_if(location)
        expect_ident("if")
        expect(TOK_LPAREN)
        condition = parse_expression
        expect(TOK_RPAREN)

        then_block = parse_block_or_statement

        else_block = []
        if match_ident("else")
          if check_ident("if")
            # else if ...
            elif_loc = loc
            elif_stmt = nested { parse_if(elif_loc) }
            else_block = [elif_stmt]
          else
            else_block = parse_block_or_statement
          end
        end

        IfStmt.new(
          condition: condition,
          then: then_block,
          else_: else_block,
          source_location: location
        )
      end

      def parse_block_or_statement
        if check(TOK_LBRACE)
          return parse_block
        end

        stmt = parse_statement
        return [stmt] unless stmt.nil?

        []
      end

      def parse_for(location)
        expect_ident("for")
        expect(TOK_LPAREN)

        # Initializer: let i: bigint = 0n  or  let i = 0n
        init_loc = loc
        if check_ident("let") || check_ident("const") || check_ident("var")
          init_stmt = parse_variable_decl(init_loc)
          unless init_stmt.is_a?(VariableDeclStmt)
            init_stmt = VariableDeclStmt.new(
              name: "_i",
              mutable: true,
              init: BigIntLiteral.new(value: 0),
              source_location: init_loc
            )
          end
        else
          # N-306: the TS reference's parseForStatement refuses a
          # non-declaration for-initializer with this diagnostic. This
          # branch used to silently substitute a synthetic `_i = 0` for the
          # real initializer expression, discarding it with no error.
          @errors << Diagnostic.new(
            message: "For loop must have a variable declaration initializer",
            severity: Severity::ERROR,
            loc: location
          )
          init_stmt = VariableDeclStmt.new(
            name: "_i",
            mutable: true,
            init: BigIntLiteral.new(value: 0),
            source_location: init_loc
          )
          # Skip to the semicolon
          while !check(TOK_SEMICOLON) && !check(TOK_EOF)
            advance
          end
          # N-135: only this branch stops ON the `;`; the variable_decl
          # above already consumed its own, so matching again there
          # swallowed an empty condition slot's `;`.
          match(TOK_SEMICOLON)
        end

        # Condition
        if check(TOK_SEMICOLON)
          # N-135: the TS reference refuses an empty condition slot; the
          # placeholder below only keeps the AST well-formed.
          @errors << Diagnostic.new(
            message: "For loop must have a condition",
            severity: Severity::ERROR,
            loc: location
          )
          condition = BoolLiteral.new(value: false)
        else
          condition = parse_expression
        end
        expect(TOK_SEMICOLON)

        # Update
        update_loc = loc
        if check(TOK_RPAREN)
          # N-132: the TS reference refuses an empty update slot; the
          # placeholder below only keeps the AST well-formed.
          @errors << Diagnostic.new(
            message: "For loop must have an update expression",
            severity: Severity::ERROR,
            loc: location
          )
          update = ExpressionStmt.new(
            expr: BigIntLiteral.new(value: 0),
            source_location: update_loc
          )
        else
          update_expr = parse_expression
          update = ExpressionStmt.new(expr: update_expr, source_location: update_loc)
        end

        expect(TOK_RPAREN)

        body = parse_block_or_statement

        ForStmt.new(
          init: init_stmt,
          condition: condition,
          update: update,
          body: body,
          source_location: location
        )
      end

      def parse_return(location)
        expect_ident("return")

        value = nil
        if !check(TOK_SEMICOLON) && !check(TOK_RBRACE) && !check(TOK_EOF) && !on_new_line?
          value = parse_expression
        end

        match(TOK_SEMICOLON) # F-064: one terminator; a second `;` is an EmptyStatement
        ReturnStmt.new(value: value, source_location: location)
      end

      def parse_expression_statement(location)
        expr = parse_expression

        # Check for assignment: expr = value
        if match(TOK_ASSIGN)
          value = parse_expression
          match(TOK_SEMICOLON) # F-064: one terminator; a second `;` is an EmptyStatement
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
          if match(kind)
            right = parse_expression
            match(TOK_SEMICOLON) # F-064: one terminator; a second `;` is an EmptyStatement
            value = BinaryExpr.new(op: bin_op, left: expr, right: right)
            return AssignmentStmt.new(target: expr, value: value, source_location: location)
          end
        end

        match(TOK_SEMICOLON) # F-064: one terminator; a second `;` is an EmptyStatement
        ExpressionStmt.new(expr: expr, source_location: location)
      end

      # -- Expression parsing -----------------------------------------------
      # Operator precedence (lowest to highest):
      #   ternary (? :)
      #   logical or (||)
      #   logical and (&&)
      #   bitwise or (|)
      #   bitwise xor (^)
      #   bitwise and (&)
      #   equality (=== !==)
      #   comparison (< <= > >=)
      #   shift (<< >>)
      #   additive (+ -)
      #   multiplicative (* / %)
      #   unary (! - ~)
      #   postfix (. [] () ++ --)
      #   primary

      def parse_expression
        nested { parse_ternary }
      end

      def parse_ternary
        expr = parse_or
        if match(TOK_QUESTION)
          consequent = nested { parse_ternary }
          expect(TOK_COLON)
          alternate = nested { parse_ternary }
          return TernaryExpr.new(
            condition: expr,
            consequent: consequent,
            alternate: alternate
          )
        end
        expr
      end

      def parse_or
        start = loc
        left = parse_and
        while match(TOK_PIPEPIPE)
          right = parse_and
          left = BinaryExpr.new(op: "||", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_and
        start = loc
        left = parse_bitwise_or
        while match(TOK_AMPAMP)
          right = parse_bitwise_or
          left = BinaryExpr.new(op: "&&", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_bitwise_or
        start = loc
        left = parse_bitwise_xor
        while match(TOK_PIPE)
          right = parse_bitwise_xor
          left = BinaryExpr.new(op: "|", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_bitwise_xor
        start = loc
        left = parse_bitwise_and
        while match(TOK_CARET)
          right = parse_bitwise_and
          left = BinaryExpr.new(op: "^", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_bitwise_and
        start = loc
        left = parse_equality
        while match(TOK_AMP)
          right = parse_equality
          left = BinaryExpr.new(op: "&", left: left, right: right, source_location: start)
        end
        left
      end

      def parse_equality
        start = loc
        left = parse_comparison
        loop do
          if match(TOK_EQEQEQ)
            right = parse_comparison
            left = BinaryExpr.new(op: "===", left: left, right: right, source_location: start)
          elsif match(TOK_NOTEQEQ)
            right = parse_comparison
            left = BinaryExpr.new(op: "!==", left: left, right: right, source_location: start)
          elsif match(TOK_EQEQ)
            right = parse_comparison
            left = BinaryExpr.new(op: "===", left: left, right: right, source_location: start)
          elsif match(TOK_NOTEQ)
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
          if match(TOK_LT)
            right = parse_shift
            left = BinaryExpr.new(op: "<", left: left, right: right, source_location: start)
          elsif match(TOK_LTEQ)
            right = parse_shift
            left = BinaryExpr.new(op: "<=", left: left, right: right, source_location: start)
          elsif match(TOK_GT)
            right = parse_shift
            left = BinaryExpr.new(op: ">", left: left, right: right, source_location: start)
          elsif match(TOK_GTEQ)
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
          if match(TOK_LSHIFT)
            right = parse_additive
            left = BinaryExpr.new(op: "<<", left: left, right: right, source_location: start)
          elsif match(TOK_RSHIFT)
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
          if match(TOK_PLUS)
            right = parse_multiplicative
            left = BinaryExpr.new(op: "+", left: left, right: right, source_location: start)
          elsif match(TOK_MINUS)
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
          if match(TOK_STAR)
            right = parse_unary
            left = BinaryExpr.new(op: "*", left: left, right: right, source_location: start)
          elsif match(TOK_SLASH)
            right = parse_unary
            left = BinaryExpr.new(op: "/", left: left, right: right, source_location: start)
          elsif match(TOK_PERCENT)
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
        if match(TOK_BANG)
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "!", operand: operand, source_location: op_loc)
        end
        if match(TOK_MINUS)
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "-", operand: operand, source_location: op_loc)
        end
        if match(TOK_TILDE)
          operand = nested { parse_unary }
          return UnaryExpr.new(op: "~", operand: operand, source_location: op_loc)
        end
        # Prefix ++ and --
        if match(TOK_PLUSPLUS)
          operand = nested { parse_unary }
          return IncrementExpr.new(operand: operand, prefix: true)
        end
        if match(TOK_MINUSMINUS)
          operand = nested { parse_unary }
          return DecrementExpr.new(operand: operand, prefix: true)
        end
        parse_postfix
      end

      def parse_postfix
        expr = parse_primary
        loop do
          # Member access: expr.name
          if match(TOK_DOT)
            prop_tok = expect(TOK_IDENT)
            prop_name = prop_tok.value

            # Check for call: expr.name(...)
            if check(TOK_LPAREN)
              args = parse_call_args
              if expr.is_a?(Identifier) && expr.name == "this"
                expr = CallExpr.new(
                  callee: MemberExpr.new(
                    object: Identifier.new(name: "this", source_location: expr.source_location),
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
              if expr.is_a?(Identifier) && expr.name == "this"
                expr = PropertyAccessExpr.new(property: prop_name, source_location: expr.source_location)
              else
                expr = MemberExpr.new(object: expr, property: prop_name)
              end
            end

          # Index access: expr[index]
          elsif match(TOK_LBRACKET)
            index = parse_expression
            expect(TOK_RBRACKET)
            expr = IndexAccessExpr.new(object: expr, index: index)

          # Direct call: expr(...)
          elsif check(TOK_LPAREN) && callable?(expr)
            args = parse_call_args
            expr = CallExpr.new(callee: expr, args: args)

          # Postfix ++
          elsif !on_new_line? && match(TOK_PLUSPLUS)
            expr = IncrementExpr.new(operand: expr, prefix: false)

          # Postfix --
          elsif !on_new_line? && match(TOK_MINUSMINUS)
            expr = DecrementExpr.new(operand: expr, prefix: false)

          # TypeScript 'as' type assertion -- skip the type, return expression
          elsif check_ident("as")
            advance
            parse_type

          else
            break
          end
        end
        expr
      end

      def callable?(expr)
        expr.is_a?(Identifier)
      end

      def parse_call_args
        expect(TOK_LPAREN)
        args = []
        while !check(TOK_RPAREN) && !check(TOK_EOF)
          arg = parse_expression
          args << arg
          break unless match(TOK_COMMA)
        end
        expect(TOK_RPAREN)
        args
      end

      # -- asm() compiler intrinsic ----------------------------------------

      # Decode an asm({ body, in_arity?, out_arity? }) call into a CallExpr
      # whose positional args are
      #   [ByteStringLiteral(body), BigIntLiteral(in_arity), BigIntLiteral(out_arity)].
      #
      # Two surface body shapes are accepted:
      #   - Hex string literal:  body: '76a90088ac'
      #   - Array of opcode names / push() calls:
      #     body: [OP_DUP, OP_HASH160, push('1234abcd'), OP_EQUALVERIFY]
      #     Each element is encoded to its byte representation at parse time,
      #     so the resulting IR is byte-identical to the equivalent hex body.
      #
      # The optional generic type argument asm<T>({...}) marks the expression
      # form; the captured T is stashed on CallExpr#asm_return_type. T must be
      # one of bigint, boolean, or ByteString.
      #
      # On malformed input we still return a syntactically valid CallExpr so
      # later passes can produce additional diagnostics without crashing.
      def parse_asm_call
        callee = Identifier.new(name: "asm")

        # Capture the optional generic type argument asm<T>({...}) BEFORE
        # arg-shape diagnostics so the expression form still records its
        # return type even when other args are malformed.
        asm_return_type = parse_asm_generic_type_arg

        unless check(TOK_LPAREN)
          add_error("asm() expects a call argument list '(...)'")
          return CallExpr.new(callee: callee, args: [], asm_return_type: asm_return_type)
        end
        advance # consume '('

        # Collect the single object-literal argument.
        if check(TOK_RPAREN)
          advance
          add_error("asm() expects exactly one object-literal argument { body, in_arity?, out_arity? }, got 0 arguments")
          return CallExpr.new(callee: callee, args: [], asm_return_type: asm_return_type)
        end

        unless check(TOK_LBRACE)
          add_error("asm() argument must be an object literal { body: '<hex>', in_arity?: <int>, out_arity?: <int> }")
          # Skip to the closing paren so the parser can recover.
          advance until check(TOK_RPAREN) || check(TOK_EOF)
          match(TOK_RPAREN)
          return CallExpr.new(callee: callee, args: [], asm_return_type: asm_return_type)
        end

        body_expr, in_arity_expr, out_arity_expr = parse_asm_object_literal

        # Allow (and ignore) a trailing comma, then expect the closing paren.
        match(TOK_COMMA)
        if check(TOK_RPAREN)
          advance
        else
          add_error("asm() expects exactly one object-literal argument { body, in_arity?, out_arity? }")
          advance until check(TOK_RPAREN) || check(TOK_EOF)
          match(TOK_RPAREN)
        end

        if body_expr.nil?
          add_error("asm() requires a 'body' field with a hex string literal value")
          body_expr = ByteStringLiteral.new(value: "")
        end
        # Defaults: in_arity=0, out_arity=1. The out_arity=1 default reflects
        # the public-method-must-terminate-truthy invariant.
        in_arity_expr ||= BigIntLiteral.new(value: 0)
        out_arity_expr ||= BigIntLiteral.new(value: 1)

        CallExpr.new(
          callee: callee,
          args: [body_expr, in_arity_expr, out_arity_expr],
          asm_return_type: asm_return_type
        )
      end

      # Parse the optional generic type argument on asm<T>({...}). Returns the
      # captured primitive type name when present and valid, or nil if the
      # call has no type argument. Pushes a diagnostic (and returns nil) when
      # the type argument is present but not a primitive value type.
      def parse_asm_generic_type_arg
        return nil unless check(TOK_LT)

        advance # consume '<'
        type_args = []
        until check(TOK_GT) || check(TOK_EOF)
          if check(TOK_IDENT)
            type_args << advance.value
          else
            advance
          end
          break unless match(TOK_COMMA)
        end
        match(TOK_GT)

        if type_args.empty?
          return nil
        end
        if type_args.length > 1
          add_error("asm<T>() takes at most one type argument, got #{type_args.length}")
          return nil
        end
        text = type_args[0]
        return text if %w[bigint boolean ByteString].include?(text)

        add_error("asm<T>() return type must be 'bigint', 'boolean', or 'ByteString'; got '#{text}'")
        nil
      end

      # Parse the asm() object literal body. Returns
      # [body_expr_or_nil, in_arity_expr_or_nil, out_arity_expr_or_nil].
      def parse_asm_object_literal
        expect(TOK_LBRACE)

        body_expr = nil
        in_arity_expr = nil
        out_arity_expr = nil

        while !check(TOK_RBRACE) && !check(TOK_EOF)
          key_tok = peek
          unless key_tok.kind == TOK_IDENT
            advance
            next
          end
          key = advance.value
          expect(TOK_COLON)

          case key
          when "body"
            if check(TOK_STRING)
              body_expr = ByteStringLiteral.new(value: advance.value)
            elsif check(TOK_LBRACKET)
              body_expr = ByteStringLiteral.new(value: encode_asm_array_body)
            else
              add_error("asm() body must be a hex string literal or an array of opcode names / push() calls.")
              # consume the offending value expression for recovery
              parse_expression
              body_expr = ByteStringLiteral.new(value: "")
            end
          when "in_arity"
            in_arity_expr = parse_asm_arity_literal("in_arity")
          when "out_arity"
            out_arity_expr = parse_asm_arity_literal("out_arity")
          else
            add_error("asm() does not accept the '#{key}' field; valid fields are 'body', 'in_arity', 'out_arity'.")
            parse_expression # consume the value for recovery
          end

          break unless match(TOK_COMMA)
        end

        expect(TOK_RBRACE)
        [body_expr, in_arity_expr, out_arity_expr]
      end

      # Decode a non-negative integer literal arity field for asm(). Returns a
      # BigIntLiteral, or nil (with a diagnostic) on error.
      def parse_asm_arity_literal(field_name)
        if check(TOK_NUMBER)
          lit = TsParser.parse_number(advance.value)
          if lit.is_a?(BigIntLiteral) && lit.value >= 0
            return lit
          end
          add_error("asm() #{field_name} must be a non-negative integer literal")
          return nil
        end
        if check(TOK_MINUS)
          add_error("asm() #{field_name} must be a non-negative integer literal")
          parse_expression # consume for recovery
          return nil
        end
        add_error("asm() #{field_name} must be a non-negative integer literal")
        parse_expression # consume for recovery
        nil
      end

      # Encode an asm({ body: [OP_DUP, push(0x42), ...] }) array literal to its
      # hex byte representation. Uses the same push-encoding helpers as the
      # emit pass so the bytes are byte-identical to what the emitter would
      # produce for the equivalent literal.
      def encode_asm_array_body
        expect(TOK_LBRACKET)
        hex_str = +""

        while !check(TOK_RBRACKET) && !check(TOK_EOF)
          if check(TOK_IDENT)
            name = advance.value
            # push(<literal>) call
            if name == "push" && check(TOK_LPAREN)
              advance # consume '('
              if check(TOK_RPAREN)
                advance
                add_error("push() takes exactly one literal argument, got 0")
              else
                encoded = encode_asm_push_literal
                hex_str << encoded if encoded
                # tolerate (and report) extra args
                if match(TOK_COMMA)
                  add_error("push() takes exactly one literal argument")
                  advance until check(TOK_RPAREN) || check(TOK_EOF)
                end
                match(TOK_RPAREN)
              end
            else
              b = Codegen.opcode_byte(name)
              if b.nil?
                add_error("Unknown opcode '#{name}' in asm() body array. Expected an OP_* identifier (e.g. OP_DUP, OP_HASH160) or a push(...) call.")
              else
                hex_str << format("%02x", b)
              end
            end
          else
            add_error("asm() body array element must be an opcode identifier (e.g. OP_DUP) or a push(<literal>) call")
            advance
          end

          break unless match(TOK_COMMA)
        end

        expect(TOK_RBRACKET)
        hex_str
      end

      # Encode a literal argument passed to push(...) inside an asm() body
      # array. Returns the encoded hex string, or nil on error (with a
      # diagnostic pushed).
      def encode_asm_push_literal
        if check(TOK_NUMBER)
          lit = TsParser.parse_number(advance.value)
          h, = Codegen.encode_push_big_int(lit.value)
          return h
        end
        if check(TOK_MINUS)
          advance
          unless check(TOK_NUMBER)
            add_error("push() argument must be a literal value (bigint, number, boolean, or hex string), got prefix expression")
            return nil
          end
          lit = TsParser.parse_number(advance.value)
          h, = Codegen.encode_push_big_int(-lit.value)
          return h
        end
        if check_ident("true")
          advance
          return "51" # OP_TRUE
        end
        if check_ident("false")
          advance
          return "00" # OP_FALSE (alias of OP_0)
        end
        if check(TOK_STRING)
          raw = advance.value
          if raw.length.odd? || !raw.match?(/\A[0-9a-fA-F]*\z/)
            add_error("push() ByteString argument must be even-length hex (got '#{raw}')")
            return nil
          end
          return Codegen.encode_push_bytes_hex([raw].pack("H*"))
        end

        add_error("push() argument must be a literal value (bigint, number, boolean, or hex string)")
        parse_expression # consume for recovery
        nil
      end

      def parse_primary
        tok = peek

        # Number literal
        if tok.kind == TOK_NUMBER
          advance
          return TsParser.parse_number(tok.value)
        end

        # String literal
        if tok.kind == TOK_STRING
          lit_loc = loc
          advance
          return ByteStringLiteral.new(value: tok.value, source_location: lit_loc)
        end

        # Identifier, keyword, or call
        if tok.kind == TOK_IDENT
          ident_loc = loc
          advance
          name = tok.value

          return BoolLiteral.new(value: true) if name == "true"
          return BoolLiteral.new(value: false) if name == "false"
          return Identifier.new(name: "this", source_location: ident_loc) if name == "this"
          return Identifier.new(name: "super", source_location: ident_loc) if name == "super"

          # asm({ body, in_arity?, out_arity? }) compiler intrinsic --
          # normalise the object-literal argument into a CallExpr with three
          # positional args (body, in_arity, out_arity) so downstream passes
          # only have to walk a CallExpr. The optional generic type argument
          # asm<T>(...) flags the expression form, captured on
          # CallExpr#asm_return_type.
          if name == "asm" && (check(TOK_LT) || check(TOK_LPAREN))
            return parse_asm_call
          end

          # Function call: name(...)
          if check(TOK_LPAREN)
            args = parse_call_args
            return CallExpr.new(callee: Identifier.new(name: name, source_location: ident_loc), args: args)
          end

          return Identifier.new(name: name, source_location: ident_loc)
        end

        # Parenthesized expression
        if tok.kind == TOK_LPAREN
          advance
          expr = parse_expression
          expect(TOK_RPAREN)
          return expr
        end

        # Array literal: [a, b, c]
        if tok.kind == TOK_LBRACKET
          return parse_array_literal
        end

        add_error("line #{tok.line}: unexpected token #{tok.value.inspect}")
        advance
        BigIntLiteral.new(value: 0)
      end

      def parse_array_literal
        expect(TOK_LBRACKET)
        elements = []
        while !check(TOK_RBRACKET) && !check(TOK_EOF)
          elem = parse_expression
          elements << elem
          break unless match(TOK_COMMA)
        end
        expect(TOK_RBRACKET)
        # Emit a dedicated ArrayLiteralExpr so downstream passes
        # (typecheck, ANF-lowering for +checkMultiSig+) see the same
        # array_literal node shape used by every other format parser.
        # The +expand_fixed_arrays+ pass still accepts the legacy
        # +CallExpr(FixedArray, args)+ shape for backwards compatibility
        # with property-initializer paths in other format parsers.
        ArrayLiteralExpr.new(elements: elements)
      end

      # -- Number parsing ---------------------------------------------------

      def self.parse_number(s)
        val = begin
          Integer(s, 0)
        rescue ArgumentError
          0
        end
        # No int64 clamp: BigIntLiteral carries arbitrary-precision Integer
        # values end-to-end. The IR JSON encoder in _make_load_const_int
        # promotes oversize values to the `"...n"` decimal-string discriminator
        # so cross-tier consumers (Go encoding/json, Python json) can round-
        # trip 256-bit constants like the secp256k1 group order used by
        # schnorr-zkp's s-bound assert without precision loss.
        BigIntLiteral.new(value: val)
      end
    end

    # -----------------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------------

    # Parse a TypeScript-syntax Runar contract (.runar.ts).
    #
    # @param source [String] the source code
    # @param file_name [String] the file name (used in diagnostics)
    # @return [ParseResult]
    def self.parse_ts(source, file_name)
      # F-011: run the parser below and keep its tokenizer's diagnostics.
      # DoS-bound size guard, enforced at every exported parser entry, not
      # just _parse_source. N-136.
      RunarCompiler::Frontend::InputLimits.assert_source_bytes_under_limit(source)
      # X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
      lone_cr = RunarCompiler::Frontend::InputLimits.lone_cr_guard_result(source)
      return lone_cr unless lone_cr.nil?

      lex = []
      Frontend.with_lex_errors(
        InputLimits.with_nesting_limit(file_name) { _parse_ts_tokens(source, file_name, lex) }, lex
      )
    end

    def self._parse_ts_tokens(source, file_name, lex)
      p = TsParser.new(file_name)
      toks, directives = TsTokens.tokenize(source, lex, file_name)
      p.tokens = toks
      p.directives = directives
      p.source = source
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
