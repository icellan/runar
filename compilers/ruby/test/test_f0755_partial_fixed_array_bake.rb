# frozen_string_literal: true

require_relative "test_helper"

require "runar_compiler/frontend/ast_nodes"
require "runar_compiler/frontend/diagnostic"
require "runar_compiler/frontend/validator"
require "runar_compiler/frontend/typecheck"
require "runar_compiler/frontend/anf_lower"
require "runar_compiler/frontend/parser_ts"

# F-0755: constructor baking accepts a value per scalar property name. A
# FixedArray property is expanded by pass 3b into scalar leaves (board__0 ..
# board__2); supplying only some of them passed every bake check, then artifact
# assembly removed the initialised leaves from the constructor ABI and the
# regrouper reported the remainder as a "malformed synthetic-array chain" --
# an internal error that blames the IR for what is a bad constructorArgs.
#
# Proves: baking one leaf of an expanded FixedArray (or one row of a nested one)
# raises a CompilationError from the bake step itself, naming the logical array
# and the leaves that were not supplied; baking every leaf, or none, still works.
# Does not prove: anything about arrays whose leaves already carry a source
# initializer (those are all-initialised by pass 3b and are not constructor
# properties).
class TestF0755PartialFixedArrayBake < Minitest::Test
  BOARD_SRC = <<~TS
    import { StatefulSmartContract, assert } from 'runar-lang';
    import type { FixedArray } from 'runar-lang';

    export class Board extends StatefulSmartContract {
      board: FixedArray<bigint, 3>;

      constructor(board: FixedArray<bigint, 3>) {
        super(board);
        this.board = board;
      }

      public set0(v: bigint) {
        this.board[0] = v;
        assert(true);
      }
    }
  TS

  GRID_SRC = <<~TS
    import { StatefulSmartContract, assert } from 'runar-lang';
    import type { FixedArray } from 'runar-lang';

    export class Grid extends StatefulSmartContract {
      grid: FixedArray<FixedArray<bigint, 2>, 2>;

      constructor(grid: FixedArray<FixedArray<bigint, 2>, 2>) {
        super(grid);
        this.grid = grid;
      }

      public set00(v: bigint) {
        this.grid[0][0] = v;
        assert(true);
      }
    }
  TS

  def build_program(source, file_name)
    parse_result = RunarCompiler.send(:_parse_source, source, file_name)
    assert_empty parse_result.errors.map(&:format_message)
    # The one part of pass 2 the compiled program depends on: it binds the
    # continuation to its input (D25), which compile_from_program requires
    # (F-0251). The rest of pass 2 refuses a FixedArray constructor parameter.
    assert_empty RunarCompiler::Frontend::ContinuationBinding.resolve(parse_result.contract)
    # Pass 3b, as the pipeline runs it, so the FixedArray is expanded into leaves.
    expanded = RunarCompiler.send(:_expand_fixed_arrays, parse_result.contract)
    assert_empty expanded.error_strings
    RunarCompiler::Frontend.lower_to_anf(expanded.contract)
  end

  def test_baking_one_leaf_of_a_fixed_array_is_refused_at_the_bake_step
    program = build_program(BOARD_SRC, "Board.runar.ts")
    assert_equal %w[board__0 board__1 board__2 _spentOutpointHash], program.properties.map(&:name)
    err = assert_raises(RunarCompiler::CompilationError) do
      RunarCompiler.send(:_apply_constructor_args, program, { "board__0" => 7 })
    end
    assert_includes err.message, "'board'"
    assert_includes err.message, "board__1"
    assert_includes err.message, "board__2"
  end

  def test_compile_from_program_refuses_one_leaf_with_a_compilation_error
    program = build_program(BOARD_SRC, "Board.runar.ts")
    err = assert_raises(RunarCompiler::CompilationError) do
      RunarCompiler.compile_from_program(program, disable_constant_folding: true,
                                                  constructor_args: { "board__1" => 7 })
    end
    assert_includes err.message, "'board'"
  end

  def test_baking_one_row_of_a_nested_fixed_array_is_refused
    program = build_program(GRID_SRC, "Grid.runar.ts")
    err = assert_raises(RunarCompiler::CompilationError) do
      RunarCompiler.send(:_apply_constructor_args, program,
                         { "grid__0__0" => 1, "grid__0__1" => 2 })
    end
    assert_includes err.message, "'grid'"
    assert_includes err.message, "grid__1__0"
  end

  def test_baking_every_leaf_still_compiles
    program = build_program(BOARD_SRC, "Board.runar.ts")
    artifact = RunarCompiler.compile_from_program(
      program, disable_constant_folding: true,
               constructor_args: { "board__0" => 1, "board__1" => 2, "board__2" => 3 }
    )
    assert_empty artifact.abi.constructor.params
  end

  def test_baking_no_leaf_keeps_the_grouped_constructor_param
    program = build_program(BOARD_SRC, "Board.runar.ts")
    artifact = RunarCompiler.compile_from_program(program, disable_constant_folding: true,
                                                           constructor_args: {})
    assert_equal ["board"], artifact.abi.constructor.params.map(&:name)
  end
end
