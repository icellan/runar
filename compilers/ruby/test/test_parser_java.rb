# frozen_string_literal: true

require_relative "test_helper"

# Tests for the .runar.java parser.
#
# The Ruby Java parser follows the authoritative surface spec in
# compilers/java/src/main/java/runar/compiler/frontend/JavaParser.java
# and mirrors the worked examples in JavaParserTest.java.

class TestParserJava < Minitest::Test
  # Eager-load the parser so the Frontend module's AST classes are defined
  # before we reference them in test assertions.
  require "runar_compiler/frontend/parser_java"

  include RunarCompiler::Frontend

  def parse(source, file_name = "Test.runar.java")
    RunarCompiler.send(:_parse_source, source, file_name)
  end

  P2PKH_SOURCE = <<~JAVA
    package runar.examples.p2pkh;

    import runar.lang.SmartContract;
    import runar.lang.annotations.Public;
    import runar.lang.annotations.Readonly;
    import runar.lang.types.Addr;
    import runar.lang.types.PubKey;
    import runar.lang.types.Sig;
    import static runar.lang.Builtins.assertThat;
    import static runar.lang.Builtins.checkSig;
    import static runar.lang.Builtins.hash160;

    class P2PKH extends SmartContract {
        @Readonly Addr pubKeyHash;

        P2PKH(Addr pubKeyHash) {
            super(pubKeyHash);
            this.pubKeyHash = pubKeyHash;
        }

        @Public
        void unlock(Sig sig, PubKey pubKey) {
            assertThat(hash160(pubKey).equals(pubKeyHash));
            assertThat(checkSig(sig, pubKey));
        }
    }
  JAVA

  # -------------------------------------------------------------------
  # 1. Valid P2PKH
  # -------------------------------------------------------------------

  def test_parses_p2pkh_contract
    result = parse(P2PKH_SOURCE, "P2PKH.runar.java")
    assert_empty result.errors.map(&:format_message),
                 "P2PKH should parse without errors"
    refute_nil result.contract

    c = result.contract
    assert_equal "P2PKH", c.name
    assert_equal "SmartContract", c.parent_class
    assert_equal "P2PKH.runar.java", c.source_file

    assert_equal 1, c.properties.length
    pkh = c.properties[0]
    assert_equal "pubKeyHash", pkh.name
    assert pkh.readonly, "pubKeyHash should be readonly"
    assert_instance_of PrimitiveType, pkh.type
    assert_equal "Addr", pkh.type.name
    assert_nil pkh.initializer
  end

  def test_p2pkh_constructor_has_super_and_assignment
    result = parse(P2PKH_SOURCE, "P2PKH.runar.java")
    ctor = result.contract.constructor

    assert_equal "constructor", ctor.name
    assert_equal 1, ctor.params.length
    assert_equal "pubKeyHash", ctor.params[0].name

    assert_equal 2, ctor.body.length

    super_stmt = ctor.body[0]
    assert_instance_of ExpressionStmt, super_stmt
    super_call = super_stmt.expr
    assert_instance_of CallExpr, super_call
    assert_instance_of Identifier, super_call.callee
    assert_equal "super", super_call.callee.name
    assert_equal 1, super_call.args.length
    assert_equal "pubKeyHash", super_call.args[0].name

    assign_stmt = ctor.body[1]
    assert_instance_of AssignmentStmt, assign_stmt
    assert_instance_of PropertyAccessExpr, assign_stmt.target
    assert_equal "pubKeyHash", assign_stmt.target.property
    assert_instance_of Identifier, assign_stmt.value
    assert_equal "pubKeyHash", assign_stmt.value.name
  end

  def test_p2pkh_unlock_method_shape
    result = parse(P2PKH_SOURCE, "P2PKH.runar.java")
    c = result.contract
    assert_equal 1, c.methods.length

    unlock = c.methods[0]
    assert_equal "unlock", unlock.name
    assert_equal "public", unlock.visibility
    assert_equal 2, unlock.params.length
    assert_equal "Sig", unlock.params[0].type.name
    assert_equal "PubKey", unlock.params[1].type.name

    assert_equal 2, unlock.body.length

    first_stmt = unlock.body[0]
    assert_instance_of ExpressionStmt, first_stmt
    first_call = first_stmt.expr
    assert_instance_of CallExpr, first_call
    # The peer parser rewrites the static-imported `assertThat` to `assert`
    # so the shared typechecker (which only knows `assert`) accepts the call.
    assert_equal "assert", first_call.callee.name
    assert_equal 1, first_call.args.length

    # Inner: hash160(pubKey).equals(pubKeyHash) lowers to BinaryExpr(===, ...)
    # so cross-format compilation produces identical IR and script.
    equals_cmp = first_call.args[0]
    assert_instance_of BinaryExpr, equals_cmp
    assert_equal "===", equals_cmp.op
    hash160_call = equals_cmp.left
    assert_instance_of CallExpr, hash160_call
    assert_equal "hash160", hash160_call.callee.name
    assert_instance_of Identifier, equals_cmp.right
    assert_equal "pubKeyHash", equals_cmp.right.name
  end

  # -------------------------------------------------------------------
  # 2. Stateful Counter
  # -------------------------------------------------------------------

  def test_stateful_counter_contract
    source = <<~JAVA
      class Counter extends StatefulSmartContract {
          BigInteger count;
          Counter(BigInteger count) {
              super(count);
              this.count = count;
          }
      }
    JAVA

    result = parse(source, "Counter.runar.java")
    assert_empty result.errors.map(&:format_message),
                 "Counter should parse without errors"
    refute_nil result.contract

    c = result.contract
    assert_equal "Counter", c.name
    assert_equal "StatefulSmartContract", c.parent_class
    assert_equal 1, c.properties.length

    count_prop = c.properties[0]
    assert_equal "count", count_prop.name
    refute count_prop.readonly, "count should be mutable in a stateful contract"
    assert_equal "bigint", count_prop.type.name
  end

  # -------------------------------------------------------------------
  # 3. Property initializer
  # -------------------------------------------------------------------

  def test_property_initializer
    source = <<~JAVA
      class Counter extends StatefulSmartContract {
          BigInteger count = BigInteger.ZERO;
          @Readonly PubKey owner;
          Counter(PubKey owner) { super(owner); this.owner = owner; }
      }
    JAVA

    result = parse(source, "Counter.runar.java")
    assert_empty result.errors.map(&:format_message),
                 "Counter should parse without errors"
    refute_nil result.contract

    c = result.contract
    assert_equal 2, c.properties.length

    count_prop = c.properties.find { |p| p.name == "count" }
    refute_nil count_prop
    refute_nil count_prop.initializer,
               "count should carry its literal initializer"
    assert_instance_of BigIntLiteral, count_prop.initializer
    assert_equal 0, count_prop.initializer.value
  end

  # -------------------------------------------------------------------
  # 4. Unknown base class is rejected
  # -------------------------------------------------------------------

  def test_rejects_unknown_base_class
    source = "class Bad extends Frobulator { }"
    result = parse(source, "Bad.runar.java")
    refute_empty result.errors, "parser should reject unknown base classes"
    assert result.errors.any? { |d| d.message.include?("Frobulator") },
           "error should mention the unrecognized base class"
  end

  # -------------------------------------------------------------------
  # 5. Missing extends clause is rejected
  # -------------------------------------------------------------------

  def test_rejects_missing_extends_clause
    source = "class Bad { @Readonly Addr pkh; }"
    result = parse(source, "Bad.runar.java")
    refute_empty result.errors, "parser should reject missing extends clause"
    assert result.errors.any? { |d| d.message.include?("must extend") },
           "error should mention the missing extends clause"
  end

  # -------------------------------------------------------------------
  # 6. ByteString.fromHex lowering
  # -------------------------------------------------------------------

  def test_bytestring_from_hex_is_literal
    source = <<~JAVA
      class C extends SmartContract {
          @Readonly ByteString magic;
          @Public void check() {
              assertThat(magic.equals(ByteString.fromHex("deadbeef")));
          }
      }
    JAVA

    result = parse(source, "C.runar.java")
    assert_empty result.errors.map(&:format_message)
    refute_nil result.contract

    check = result.contract.methods[0]
    stmt = check.body[0]
    assert_instance_of ExpressionStmt, stmt
    assert_call = stmt.expr
    # `.equals(...)` lowers to BinaryExpr(===, ...) with a ByteStringLiteral
    # (from fromHex) on the right.
    equals_cmp = assert_call.args[0]
    assert_instance_of BinaryExpr, equals_cmp
    assert_equal "===", equals_cmp.op
    lit = equals_cmp.right
    assert_instance_of ByteStringLiteral, lit
    assert_equal "deadbeef", lit.value
  end

  # -------------------------------------------------------------------
  # 7. BigInteger.valueOf lowering
  # -------------------------------------------------------------------

  def test_big_integer_value_of_is_literal
    source = <<~JAVA
      class C extends SmartContract {
          @Readonly BigInteger threshold;
          @Public void check(BigInteger x) {
              assertThat(x == BigInteger.valueOf(7));
          }
      }
    JAVA

    result = parse(source, "C.runar.java")
    assert_empty result.errors.map(&:format_message)
    refute_nil result.contract

    check = result.contract.methods[0]
    stmt = check.body[0]
    assert_instance_of ExpressionStmt, stmt
    assert_call = stmt.expr
    cmp = assert_call.args[0]
    assert_instance_of BinaryExpr, cmp
    assert_equal "===", cmp.op
    assert_instance_of Identifier, cmp.left
    assert_equal "x", cmp.left.name
    # RHS must be a BigIntLiteral, not a call
    assert_instance_of BigIntLiteral, cmp.right
    assert_equal 7, cmp.right.value
  end

  # -------------------------------------------------------------------
  # 8. Binary ops
  # -------------------------------------------------------------------

  def test_binary_operators_preserved
    source = <<~JAVA
      class Arith extends SmartContract {
          @Readonly BigInteger target;
          @Public void go(BigInteger a, BigInteger b) {
              BigInteger x = a + b * BigInteger.valueOf(3);
              assertThat(x >= target && a != b);
          }
      }
    JAVA

    result = parse(source, "Arith.runar.java")
    assert_empty result.errors.map(&:format_message),
                 "binary-op contract should parse without errors"
    refute_nil result.contract

    go = result.contract.methods[0]
    # First stmt: var decl x = a + b * 3
    var_decl = go.body[0]
    assert_instance_of VariableDeclStmt, var_decl
    assert_equal "x", var_decl.name

    plus = var_decl.init
    assert_instance_of BinaryExpr, plus
    assert_equal "+", plus.op
    assert_instance_of Identifier, plus.left
    assert_equal "a", plus.left.name

    times = plus.right
    assert_instance_of BinaryExpr, times
    assert_equal "*", times.op
    assert_instance_of Identifier, times.left
    assert_equal "b", times.left.name
    assert_instance_of BigIntLiteral, times.right
    assert_equal 3, times.right.value

    # Second stmt: assertThat(x >= target && a != b)
    assert_stmt = go.body[1]
    and_expr = assert_stmt.expr.args[0]
    assert_instance_of BinaryExpr, and_expr
    assert_equal "&&", and_expr.op

    ge = and_expr.left
    assert_instance_of BinaryExpr, ge
    assert_equal ">=", ge.op

    neq = and_expr.right
    assert_instance_of BinaryExpr, neq
    assert_equal "!==", neq.op
  end

  # -------------------------------------------------------------------
  # 9. Dispatch integration -- unknown extension still raises.
  # -------------------------------------------------------------------

  def test_dispatch_accepts_java_extension
    # Sanity: the dispatcher routes .runar.java to our parser.
    result = parse(P2PKH_SOURCE, "ignored.runar.java")
    assert_empty result.errors.map(&:format_message)
    refute_nil result.contract
    assert_equal "P2PKH", result.contract.name
  end
  # ---------------------------------------------------------------------------
  # N-023 (R49): a bare assignment to a property name is refused
  # ---------------------------------------------------------------------------
  #
  # On the .runar.java surface a bare name that no local or parameter shadows
  # IS the field, so `count = ...` writes state in Java. The parser used to
  # lower it as a local rebind: a stateful contract compiled with no
  # update_prop and its state never changed. Every tier refuses the bare form
  # with the TS reference's diagnostic.
  #
  # Proves: the Ruby Java parser refuses each assignment spelling (=, op=,
  # ++/--, statement or nested, any method incl. the constructor) on an
  # unshadowed property, and accepts this.x writes plus local / parameter /
  # for-variable shadowing, honouring Java block scope.
  # Does not prove: other tiers (conformance/negatives N166 covers them), or
  # anything about bare reads, which R49 leaves alone.

  N023_MSG = "bare assignment to property 'count' is not allowed; write `this.count = ...`"
  N023_CTOR = "super(count);\n        this.count = count;"

  def n023_source(body, params: "", ctor_param: "count", ctor_body: N023_CTOR)
    <<~JAVA
      package p;
      import runar.lang.StatefulSmartContract;
      import runar.lang.annotations.Public;
      import runar.lang.types.Bigint;
      import static runar.lang.Builtins.assertThat;

      class BareCounter extends StatefulSmartContract {
          Bigint count;

          BareCounter(Bigint #{ctor_param}) {
              #{ctor_body}
          }

          @Public
          void increment(#{params}) {
              #{body}
          }
      }
    JAVA
  end

  def n023_errors(src)
    parse(src, "BareCounter.runar.java").errors
      .select { |e| e.severity == RunarCompiler::Frontend::Severity::ERROR }
      .map(&:message)
  end

  N023_REFUSED = [
    "count = count.plus(Bigint.ONE);",
    "count += Bigint.ONE;",
    "count++;",
    "--count;",
    "if (this.count.gt(Bigint.ZERO)) { count = Bigint.ONE; }",
    "for (Bigint i = Bigint.ZERO; i.lt(Bigint.TWO); count++) { assertThat(true); }",
    "assertThat((count++).gt(Bigint.ZERO));",
    "if (this.count.gt(Bigint.ZERO)) { Bigint count = Bigint.ONE; this.count = count; }\n        count = Bigint.TWO;",
    "count = Bigint.ONE;\n        Bigint count = Bigint.TWO;\n        this.count = count;",
  ].freeze

  def test_n023_refuses_bare_property_assignment
    N023_REFUSED.each do |body|
      assert_includes n023_errors(n023_source(body)), N023_MSG, "not refused: #{body}"
    end
    src = n023_source("this.count = this.count.plus(Bigint.ONE);",
                      ctor_param: "c", ctor_body: "super(c);\n        count = c;")
    assert_includes n023_errors(src), N023_MSG, "constructor bare write not refused"
  end

  # F-1388: the bare-property rule (N-023) looked only at an identifier target,
  # so a write through an index (`count[0] = ...`, `count[0]++`) rooted in an
  # unshadowed property parsed without the diagnostic. Proves: the write target
  # is followed through its index chain, with the N-023 shadowing rules, and
  # bare indexed reads stay accepted. Does not prove: anything past the parser
  # (validation or stack lowering refused these writes before this rule did).
  def test_f1388_indexed_write_through_bare_property
    [
      "count[0] = Bigint.ONE;",
      "count[0][1] = Bigint.ONE;",
      "count[0] += Bigint.ONE;",
      "count[0]++;",
      "--count[0];",
      "if (this.count.gt(Bigint.ZERO)) { count[0] = Bigint.ONE; }",
      "assertThat((count[0]++).gt(Bigint.ZERO));",
    ].each do |body|
      assert_equal [N023_MSG], n023_errors(n023_source(body)), body
    end
    [
      ["this.count[0] = Bigint.ONE;", ""],
      ["this.count[0]++;", ""],
      ["Bigint count = this.count;\n        count[0] = Bigint.ONE;", ""],
      ["count[0] = Bigint.ONE;", "Bigint count"],
      ["for (Bigint count = Bigint.ZERO; count.lt(Bigint.TWO); count++) { count[0] = Bigint.ONE; }", ""],
      ["this.count = count[0];", ""],
      ["this.count[count] = Bigint.ONE;", ""],
    ].each do |body, params|
      assert_empty n023_errors(n023_source(body, params: params)), body
    end
  end

  def test_n023_accepts_shadowed_or_explicit_assignment
    [
      ["this.count = this.count.plus(Bigint.ONE);", ""],
      ["Bigint count = this.count;\n        count = count.plus(Bigint.ONE);\n        this.count = count;", ""],
      ["count = count.plus(Bigint.ONE);\n        this.count = count;", "Bigint count"],
      ["for (Bigint count = Bigint.ZERO; count.lt(Bigint.TWO); count++) { assertThat(true); }\n" \
       "        this.count = this.count.plus(Bigint.ONE);", ""],
      ["this.count = count.plus(Bigint.ONE);", ""],
    ].each do |body, params|
      assert_empty n023_errors(n023_source(body, params: params)), "control refused: #{body}"
    end
  end

  # N-134: TS's ten compound assignment operators (+ - * / % & | ^ << >>)
  # lower `t op= e` to `t = t op e`, as a statement and in a for-header
  # update slot (where the loop rule, not the parser, refuses a non-unit
  # step). Before N-134 Ruby refused `<<= >>= &= |= ^=` everywhere and
  # `*= /= %=` in a for update. Proves the parsed shape for all ten on a
  # local, a bigint property and a ByteString property, and in a for update.
  # Does not prove byte parity with the other tiers
  # (conformance/negatives/java-compound-assign-parity.test.ts pins that).
  N134_OPS = [["+=", "+"], ["-=", "-"], ["*=", "*"], ["/=", "/"], ["%=", "%"],
              ["<<=", "<<"], [">>=", ">>"], ["&=", "&"], ["|=", "|"], ["^=", "^"]].freeze

  def n134_name(e)
    return e.name if e.is_a?(Identifier)
    assert_kind_of PropertyAccessExpr, e
    e.property
  end

  def n134_assert_compound(stmt, target, op)
    assert_kind_of AssignmentStmt, stmt
    assert_equal target, n134_name(stmt.target)
    assert_kind_of BinaryExpr, stmt.value
    assert_equal op, stmt.value.op
    assert_equal target, n134_name(stmt.value.left)
  end

  def test_n134_compound_assignment_all_ten_operators
    lines = ["Bigint t = d;"]
    want = []
    N134_OPS.each do |tok, op|
      lines << "t #{tok} 3;" << "this.count #{tok} t;"
      want << ["t", op] << ["count", op]
    end
    N134_OPS[7..].each do |tok, op|
      lines << "this.tag #{tok} m;"
      want << ["tag", op]
    end
    src = <<~JAVA
      package p;
      import runar.lang.StatefulSmartContract;
      import runar.lang.annotations.Public;
      import runar.lang.types.Bigint;
      import runar.lang.types.ByteString;

      class C extends StatefulSmartContract {
          Bigint count;
          ByteString tag;

          C(Bigint count, ByteString tag) {
              super(count, tag);
              this.count = count;
              this.tag = tag;
          }

          @Public
          void step(Bigint d, ByteString m) {
              #{lines.join("\n        ")}
          }
      }
    JAVA
    r = parse(src, "C.runar.java")
    assert_empty r.errors.map(&:message)
    stmts = r.contract.methods[0].body
    assert_equal want.size + 1, stmts.size
    want.each_with_index { |(target, op), i| n134_assert_compound(stmts[i + 1], target, op) }
  end

  def test_n134_compound_assignment_in_for_update
    N134_OPS.each do |tok, op|
      r = parse(n023_source("for (Bigint i = Bigint.ZERO; i < 2; i #{tok} 2) { assertThat(true); }"),
                "BareCounter.runar.java")
      assert_empty r.errors.map(&:message), "#{tok} refused"
      f = r.contract.methods[0].body[0]
      assert_kind_of ForStmt, f
      n134_assert_compound(f.update, "i", op)
    end
  end

  # -------------------------------------------------------------------
  # F-205: annotation names — a qualified `@pkg.Public` must be read, and
  # an unrecognized annotation must be a loud diagnostic (never a silent
  # visibility downgrade), matching the TS reference
  # (packages/runar-compiler/src/passes/01-parse-java.ts, parseMember).
  # -------------------------------------------------------------------

  def test_qualified_public_annotation_is_recognized
    source = <<~JAVA
      class C extends SmartContract {
          C() { super(); }
          @runar.lang.annotations.Public
          void check() { assertThat(true); }
      }
    JAVA
    result = parse(source, "C.runar.java")
    assert_empty result.errors.map(&:message)
    assert_equal 1, result.contract.methods.size
    assert_equal "public", result.contract.methods[0].visibility
  end

  def test_misspelled_annotation_is_a_loud_error_not_a_silent_downgrade
    # Claim (2): a misspelled annotation (@Publlic) must be refused with a
    # diagnostic, exactly as the TS reference refuses it ("unsupported
    # annotation @Publlic"). Before the fix this parsed with zero errors
    # and the method silently stayed private.
    source = <<~JAVA
      class C extends SmartContract {
          C() { super(); }
          @Publlic
          void check() { assertThat(true); }
      }
    JAVA
    result = parse(source, "C.runar.java")
    assert_equal ["unsupported annotation @Publlic"], result.errors.map(&:message)
  end

  # ---------------------------------------------------------------------------
  # F-0453: a token that cannot start an expression is refused
  # ---------------------------------------------------------------------------
  #
  # The primary-expression parser used to consume any unexpected token and
  # return the literal 0, so a malformed operand compiled into a weaker
  # predicate. Proves: the Ruby Java parser reports a located error for these
  # operands. Does not prove: the wording or verdict of other tiers.

  def f0453_source(expr)
    <<~JAVA
      import runar.lang.SmartContract;
      import runar.lang.annotations.Public;
      import runar.lang.annotations.Readonly;

      class JavaZero extends SmartContract {
          @Readonly Bigint x;

          JavaZero(Bigint x) {
              super(x);
              this.x = x;
          }

          @Public
          void unlock(Bigint y) {
              assertThat(#{expr});
          }
      }
    JAVA
  end

  def test_f0453_unexpected_token_is_refused_not_zero
    ["y == *", "y == )", "y == = x", "y >= ;", "y == ?", "y == ."].each do |expr|
      result = parse(f0453_source(expr), "JavaZero.runar.java")
      msgs = result.errors.map(&:format_message)
      assert msgs.any? { |m| m.match?(/line 15, column \d+: unexpected token/) }, "#{expr}: #{msgs.inspect}"
    end
    assert_empty parse(f0453_source("y == x"), "JavaZero.runar.java").errors.map(&:format_message)
  end
end
