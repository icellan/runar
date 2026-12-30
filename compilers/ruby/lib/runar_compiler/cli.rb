# frozen_string_literal: true

# CLI entry point for the Runar Ruby compiler.
#
# Usage:
#   runar-compiler-ruby --source Contract.runar.rb --output artifact.json
#   runar-compiler-ruby --ir program.json --output artifact.json
#   runar-compiler-ruby --source Contract.runar.rb --hex
#   runar-compiler-ruby --source Contract.runar.rb --asm
#   runar-compiler-ruby --source Contract.runar.rb --emit-ir
#
# Direct port of compilers/python/runar_compiler/__main__.py.

require "optparse"
require "json"
require "pathname"
require "set"

require_relative "compiler"

module RunarCompiler
  module CLI
    # Wire names that are NOT the mechanical camelCase of the Ruby field name.
    # Historical Go/TS IR-JSON spellings, frozen by the cross-tier goldens and
    # by the +$defs+ in packages/runar-ir-schema/src/schemas/anf-ir.schema.json.
    # N-095 settled the +synthetic_array_chain+ tie N-094 left open: the wire
    # spelling is Go's +syntheticArrayChain+, i.e. the mechanical camelCase
    # transform, so it is deliberately NOT listed here. The three names below
    # all live on BinOp / UnaryOp / RawScript; +ANFProperty+'s only other
    # optional field is +initialValue+, and the regrouped artifact field is
    # already +fixedArray.syntheticNames+.
    SNAKE_WIRE_FIELDS = Set.new(
      %w[result_type in_arity out_arity],
    ).freeze

    # Fields whose wire name is a rename rather than a spelling transform.
    # +raw_value+ and +value_ref+ both land on "value" (they never coexist).
    FIELD_ALIASES = {
      "else_" => "else",
      "value_ref" => "value",
      "raw_value" => "value",
      # F-065 / F-088: the schema's (and the artifact ABI's) spelling.
      "sighash_type" => "sigHashType",
    }.freeze

    # Fields deliberately kept OUT of the emitted ANF IR JSON. Everything a
    # node type declares and does not list here is emitted -- see
    # +_anf_to_camel_dict+ -- so this set is the only place an in-memory-only
    # carrier may hide.
    IR_EXCLUDED_FIELDS = Set.new([
      # Decoded constant values; the wire carries the raw "value" instead.
      "const_string", "const_big_int", "const_bool", "const_int",
      # Issue #109 (@embedAlways): compiler-internal DCE opt-out on load_prop.
      # The Zig reference keeps it out of the emitted IR too.
      "preserve",
    ]).freeze
    # F-038 / F-065: +parent_class+ and the method +sighash_type+ used to be
    # listed above as in-memory carriers. They are wire data now (declared in
    # the schema), so an --emit-ir -> --ir round trip keeps the artifact's
    # parentClass and abi sigHashType; see +_anf_to_camel_dict+ for when each
    # is omitted.

    module_function

    # The name an artifact or IR gives its source file: POSIX, never absolute, and
    # never climbing out of the project, so it is the same on every machine
    # (GAP-011, F-0445). Relative to the nearest directory above the source with a
    # pnpm-workspace.yaml, else the nearest with a package.json or .git. Without
    # either: the path as typed when it is relative and stays below the working
    # directory, else the file name.
    def source_file_name(typed)
      abs = File.absolute_path(typed)
      project = nil
      dir = File.dirname(abs)
      loop do
        if File.exist?(File.join(dir, "pnpm-workspace.yaml"))
          project = dir
          break
        end
        project ||= dir if %w[package.json .git].any? { |m| File.exist?(File.join(dir, m)) }
        parent = File.dirname(dir)
        break if parent == dir

        dir = parent
      end
      if project.nil? && !absolute_path?(typed) && Pathname.new(typed).cleanpath.each_filename.first != ".."
        project = Dir.pwd
      end
      project.nil? ? File.basename(abs) : Pathname.new(abs).relative_path_from(Pathname.new(project)).to_s
    end

    def absolute_path?(path)
      Pathname.new(path).absolute?
    end

    # Maps a source path the compiler recorded to its source_file_name. +source+
    # is the --source argument, or nil for --ir: a relative path from an IR
    # already is a name.
    def source_renamer(source)
      Hash.new { |seen, p| seen[p] = p == source || absolute_path?(p) ? source_file_name(p) : p }
    end

    # Gives every source location in the ANF its source_file_name.
    def rename_ir_sources(program, rename)
      walk = lambda do |bindings|
        bindings&.each do |b|
          unless b.source_loc.nil?
            b.source_loc = b.source_loc.dup
            b.source_loc.file = rename[b.source_loc.file]
          end
          walk.call(b.value.then)
          walk.call(b.value.else_)
          walk.call(b.value.body)
        end
      end
      program&.methods&.each { |m| walk.call(m.body) }
    end

    # Does the same for the whole artifact, source map included.
    def rename_artifact_sources(artifact, rename)
      artifact.source_map&.each { |m| m.source_file = rename[m.source_file] }
      rename_ir_sources(artifact.anf, rename)
    end

    def run(argv = ARGV)
      options = {}

      parser = OptionParser.new do |opts|
        opts.banner = "Usage: runar-compiler-ruby [options]"
        opts.separator ""
        opts.separator "Runar smart contract compiler (Ruby implementation)."
        opts.separator ""

        opts.on("--ir PATH", "Path to ANF IR JSON file; trusted input only: the checks on it do not catch every unsafe program") do |path|
          options[:ir] = path
        end

        opts.on("--source PATH", "Path to .runar.* source file") do |path|
          options[:source] = path
        end

        opts.on("--output PATH", "Output artifact path (default: stdout)") do |path|
          options[:output] = path
        end

        opts.on("--hex", "Output only the script hex (no artifact JSON)") do
          options[:hex] = true
        end

        opts.on("--asm", "Output only the script ASM (no artifact JSON)") do
          options[:asm] = true
        end

        opts.on("--emit-ir", "Output only the ANF IR JSON (requires --source)") do
          options[:emit_ir] = true
        end

        opts.on(
          "--emit-ir-to PATH",
          "Write the ANF IR JSON (same bytes as --emit-ir) to PATH and keep compiling (requires --source)"
        ) do |path|
          options[:emit_ir_to] = path
        end

        opts.on("--parse-only", "Stop after parse + validate; print 'parser ok' on success (requires --source)") do
          options[:parse_only] = true
        end

        opts.on("--disable-constant-folding", "Disable the ANF constant folding pass") do
          options[:disable_constant_folding] = true
        end

        opts.on("--emit-source-map PATH", "After a successful compile, write artifact.sourceMap JSON to PATH") do |path|
          options[:emit_source_map] = path
        end

        opts.on("--no-source-map", "Omit the sourceMap key from the artifact (mutually exclusive with --emit-source-map)") do
          options[:no_source_map] = true
        end

        opts.on("--verify-lean", "Verify compiled script byte-for-byte with Lean 4 `runarVerify` and attach leanCertificate") do
          options[:verify_lean] = true
        end

        opts.on("--verify-lean-direct", "Like --verify-lean, but fail closed if canonical-ctor template fallback is needed") do
          options[:verify_lean_direct] = true
        end
      end

      parser.parse!(argv)

      # N-445: refuse the contradictory pair rather than silently dropping one.
      if options[:no_source_map] && options[:emit_source_map]
        $stderr.puts "Error: --no-source-map and --emit-source-map are mutually exclusive"
        exit 1
      end

      if !options[:ir] && !options[:source]
        $stderr.puts(
          "Usage: runar-compiler-ruby [--ir <path> | --source <path>] " \
          "[--output <path>] [--hex] [--asm] [--emit-ir] [--no-source-map]"
        )
        $stderr.puts ""
        $stderr.puts "Phase 1: Compile from ANF IR JSON to Bitcoin Script (--ir, trusted input only)."
        $stderr.puts "Phase 2: Compile from source to Bitcoin Script (--source)."
        exit 1
      end

      # F-335: --source and --ir are mutually exclusive input modes. The old
      # code picked --source silently whenever both were set (no
      # diagnostic); refuse the combination instead, matching the Go tier's
      # F-183 fix (compilers/go/main.go).
      if options[:source] && options[:ir]
        $stderr.puts "Error: --source and --ir are mutually exclusive; pass exactly one"
        exit 1
      end

      # N-220: --hex and --asm are mutually exclusive output modes, matching
      # the Go tier's F-183 refusal. The old code preferred --hex silently.
      if options[:hex] && options[:asm]
        $stderr.puts "Error: --hex and --asm are mutually exclusive; pass exactly one"
        exit 1
      end

      disable_cf = options[:disable_constant_folding] || false

      # Handle --parse-only: read source, run parse + validate, print
      # "parser ok" on success or diagnostics + non-zero exit on failure.
      # Used by the conformance runner's --parser-only universal-frontend
      # coverage check.
      if options[:parse_only]
        unless options[:source]
          $stderr.puts "--parse-only requires --source"
          exit 1
        end
        begin
          parse_warnings = RunarCompiler.parse_and_validate_only(options[:source])
        rescue RunarCompiler::CompilationError => e
          $stderr.puts "parse error: #{e.message}"
          exit 1
        rescue StandardError => e
          $stderr.puts "parse error: #{e.message}"
          exit 1
        end
        # CL-BUG-104: warnings ride stderr here too, so both CLI paths agree
        # about whether the compiler talks. Matches the Rust tier's
        # --parse-only handler (compilers/rust/src/main.rs).
        Array(parse_warnings).each { |w| $stderr.puts "warning: #{w}" }
        puts "parser ok"
        return
      end

      # Handle --emit-ir: dump ANF IR JSON, then exit — UNLESS
      # --emit-source-map was also requested. The source map is only
      # populated by the full compile (stack-lowering + emit), which this
      # IR-only snapshot never runs, so an unconditional return here used to
      # silently drop the --emit-source-map file with no diagnostic (F-255,
      # same bug as Go's F-183). When --emit-source-map is also set we fall
      # through — the same way --emit-ir-to already does — into the normal
      # compile below so the source map gets populated and written;
      # emit_ir_handled then stops us before the final hex/asm/artifact
      # output, since --emit-ir's contract is "stdout carries only the IR".
      emit_ir_handled = false
      if options[:emit_ir]
        unless options[:source]
          $stderr.puts "--emit-ir requires --source"
          exit 1
        end

        begin
          program, ir_warnings = RunarCompiler.compile_source_to_ir_collecting_warnings(
            options[:source],
            disable_constant_folding: disable_cf
          )
        rescue RunarCompiler::CompilationError => e
          $stderr.puts "Compilation error: #{e.message}"
          exit 1
        end

        # Serialize the ANFProgram to camelCase JSON (matching Go/TS output)
        rename_ir_sources(program, source_renamer(options[:source]))
        ir_json = JSON.pretty_generate(_anf_to_camel_dict(program), max_nesting: false)
        puts ir_json
        unless options[:emit_source_map]
          # F-220: this early return skips the full compile, which is where
          # warnings are otherwise printed, so print them here. When
          # --emit-source-map is set we fall through and the full compile
          # prints them; printing here too would print each one twice.
          ir_warnings.each { |w| $stderr.puts "warning: #{w}" }
          return
        end
        emit_ir_handled = true
      end

      # Handle --emit-ir-to: write the SAME bytes --emit-ir would print to a
      # file, then fall through to the normal compile below. The conformance
      # runner uses this to collect IR + hex from a single spawn.
      if options[:emit_ir_to]
        unless options[:source]
          $stderr.puts "--emit-ir-to requires --source"
          exit 1
        end

        begin
          program = RunarCompiler.compile_source_to_ir(
            options[:source],
            disable_constant_folding: disable_cf
          )
        rescue RunarCompiler::CompilationError => e
          $stderr.puts "Compilation error: #{e.message}"
          exit 1
        end

        rename_ir_sources(program, source_renamer(options[:source]))
        require "fileutils"
        ir_dir = File.dirname(options[:emit_ir_to])
        FileUtils.mkdir_p(ir_dir) unless ir_dir.empty?
        File.write(options[:emit_ir_to], JSON.pretty_generate(_anf_to_camel_dict(program), max_nesting: false) + "\n")
      end

      warnings = []
      begin
        if options[:source]
          artifact, warnings = RunarCompiler.compile_from_source_collecting_warnings(
            options[:source],
            disable_constant_folding: disable_cf
          )
        else
          artifact = RunarCompiler.compile_from_ir(
            options[:ir],
            disable_constant_folding: disable_cf
          )
        end
      rescue RunarCompiler::CompilationError => e
        $stderr.puts "Compilation error: #{e.message}"
        exit 1
      rescue StandardError => e
        $stderr.puts "Compilation error: #{e.message}"
        exit 1
      end

      # CL-BUG-104: advisory validator diagnostics go to stderr, one per line,
      # matching the Rust (`warning: {}`) and Zig (printDiagnostics) tiers.
      # Advisory only: the exit code stays 0 and stdout still carries nothing
      # but the artifact bytes.
      warnings.each { |w| $stderr.puts "warning: #{w}" }

      # N-445: --no-source-map drops the sourceMap key from the artifact.
      artifact.source_map = nil if options[:no_source_map]
      rename_artifact_sources(artifact, source_renamer(options[:source]))

      if options[:verify_lean] || options[:verify_lean_direct]
        require "digest"
        require "open3"
        require "tmpdir"

        verify_bin = ENV["RUNAR_VERIFY_BIN"].to_s
        if !verify_bin.empty?
          verify_bin = "" unless File.exist?(verify_bin)
        else
          cur = File.expand_path(Dir.pwd)
          loop do
            cand = File.join(cur, "runar-verification", ".lake", "build", "bin", "runarVerify")
            if File.exist?(cand)
              verify_bin = cand
              break
            end
            parent = File.dirname(cur)
            break if parent == cur
            cur = parent
          end
        end
        if verify_bin.empty?
          $stderr.puts "Lean verification error: `runarVerify` binary not found. Build it with `cd runar-verification && lake build runarVerify` or set RUNAR_VERIFY_BIN."
          exit 1
        end

        anf_json_str =
          if options[:ir]
            File.read(options[:ir])
          elsif options[:source]
            # Wave 92: Always extract the pre-fold ANF IR directly from source so
            # `--verify-lean` works for both stateless contracts (where `artifact.anf`
            # is nil) and Fold-ON builds (`runarVerify --fold` folds pre-fold IR).
            program, _ = RunarCompiler.compile_source_to_ir_collecting_warnings(
              options[:source],
              disable_constant_folding: true
            )
            JSON.generate(_anf_to_camel_dict(program), max_nesting: false)
          elsif !artifact.anf.nil?
            JSON.generate(RunarCompiler._serialize_anf_program(artifact.anf))
          else
            $stderr.puts "Lean verification error: ANF IR not available"
            exit 1
          end

        Dir.mktmpdir("runar-rb-lean-verify-") do |tmpdir|
          ir_path = File.join(tmpdir, "contract.ir.json")
          hex_path = File.join(tmpdir, "script.hex")
          File.write(ir_path, anf_json_str)
          File.write(hex_path, artifact.script)
          cmd = [verify_bin]
          cmd << "--fold" if options[:source] && !disable_cf
          cmd << "--require-direct" if options[:verify_lean_direct]
          cmd.push("--json", ir_path, hex_path)
          stdout, stderr, status = Open3.capture3(*cmd)
          lines = stdout.strip.split("\n").map(&:strip).reject(&:empty?)
          if lines.empty?
            $stderr.puts "Lean verification error: #{stderr.strip.empty? ? 'runarVerify failed' : stderr.strip}"
            exit 1
          end
          parsed = JSON.parse(lines.last)
          if !status.success? || parsed["ok"] != true
            $stderr.puts "Lean verification failed: #{parsed['error'] || 'runarVerify rejected'}"
            exit 1
          end
          %w[byteMatch certified cleanStack minimalData fullWrapper activePinAligned].each do |gate|
            if parsed[gate] != true
              $stderr.puts "Lean verification hardening gate failed: #{gate} != true"
              exit 1
            end
          end
          cert = parsed["certificate"]
          if !cert.is_a?(Hash) || cert["theorem"].to_s.empty?
            $stderr.puts "Lean verification returned missing certificate"
            exit 1
          end
          if cert["compilerAxioms"] != 0 || cert["nativeDecideInTCB"] != false
            $stderr.puts "Lean verification trust-base failure"
            exit 1
          end
          script_sha = Digest::SHA256.hexdigest([artifact.script].pack("H*"))
          artifact.lean_certificate = {
            "theorem" => cert["theorem"],
            "deployment" => cert["deployment"],
            "fold" => cert["fold"],
            "compilerAxioms" => cert["compilerAxioms"],
            "nativeDecideInTCB" => cert["nativeDecideInTCB"],
            "scriptSha256" => script_sha,
          }
          $stderr.puts "Lean 4 verified: #{cert['theorem']} (#{cert['deployment']}, #{cert['fold']}, compilerAxioms=0)"
        end
      end

      # Determine output
      if options[:hex]
        output = artifact.script
      elsif options[:asm]
        output = artifact.asm
      else
        output = RunarCompiler.artifact_to_json(artifact)
      end

      # --emit-source-map: write the artifact's sourceMap field as canonical
      # JSON ({"mappings":[...]}) to the requested path. Always emit the
      # wrapper object so downstream tooling sees a uniform shape even when
      # the underlying mapping table is empty.
      if options[:emit_source_map]
        sm_path = options[:emit_source_map]
        sm = artifact.source_map
        mappings = if sm && !sm.empty?
          sm.map do |m|
            {
              "opcodeIndex" => m.opcode_index,
              "sourceFile" => m.source_file,
              "line" => m.line,
              "column" => m.column,
            }
          end
        else
          []
        end
        require "fileutils"
        FileUtils.mkdir_p(File.dirname(sm_path)) if File.dirname(sm_path) != ""
        File.write(sm_path, JSON.pretty_generate({ "mappings" => mappings }) + "\n")
        $stderr.puts "Source map written to #{sm_path}"
      end

      # --emit-ir already printed the IR above; having fallen through only
      # to populate and write the source map, stop here rather than also
      # print the full hex/asm/artifact output.
      return if emit_ir_handled

      # Write output
      if options[:output]
        File.write(options[:output], output)
        $stderr.puts "Output written to #{options[:output]}"
      else
        puts output
      end
    end

    # Wire name for an ANF IR field.
    #
    # Derived from the field name instead of looked up in a hand-maintained
    # table: camelCase is the wire default, so a field added to
    # RunarCompiler::IR reaches the emitted ANF under the name the other six
    # tiers already read. Only the irregulars above are enumerated.
    #
    # N-094: the old table, paired with the emit allowlist in
    # +_anf_to_camel_dict+, dropped +sighash_flag+ entirely -- the Go loader
    # ignores unknown keys, so a +@sighash SINGLE|FORKID+ covenant
    # round-tripped through +--emit-ir+ as ALL|FORKID: one byte, same script
    # length, wrong sighash mode.
    #
    # R-113: split on +_+ and capitalize the first character of every
    # following part — the same rule as the Python tier's +_snake_key+ and
    # every parser's +snake_to_camel+. The +gsub(/_([a-z0-9])/)+ form this
    # replaces was the fourth surviving copy of the old rule, which leaves
    # +_+ before a CAPITAL in place. No ANF field name has that shape today,
    # so this moves no wire byte; it is here so the repo has ONE rule and the
    # next field named with an upper-case segment does not re-open N-094.
    def _snake_key(k)
      return FIELD_ALIASES[k] if FIELD_ALIASES.key?(k)
      return k if SNAKE_WIRE_FIELDS.include?(k)

      parts = k.split("_", -1)
      return k if parts.length <= 1

      parts[0] + parts[1..].reject(&:empty?).map { |part| part[0].upcase + part[1..] }.join
    end

    # Convert an ANF dataclass tree to a dict matching Go/TS IR JSON format.
    #
    # Works with RunarCompiler::IR struct-based objects by inspecting their
    # members, and handles arrays and primitives recursively.
    def _anf_to_camel_dict(obj)
      if obj.is_a?(Struct)
        d = {}
        has_raw_value = false

        obj.members.each do |member_name|
          name_str = member_name.to_s
          next if IR_EXCLUDED_FIELDS.include?(name_str)

          v = obj[member_name]
          next if v.nil?
          # F-038: "" is the unset parentClass (IR loaded without one).
          next if name_str == "parent_class" && v.empty?
          # F-065: the default ALL|FORKID is omitted, as in the artifact ABI.
          next if name_str == "sighash_type" && v == Frontend::SighashDirective::SIGHASH_DEFAULT

          # raw_value is the canonical Go JSON "value" field -- parse and emit its content
          if name_str == "raw_value"
            begin
              d["value"] = JSON.parse(v)
            rescue JSON::ParserError, TypeError
              d["value"] = v
            end
            has_raw_value = true
            next
          end

          # Skip value_ref if raw_value was already emitted as "value"
          next if name_str == "value_ref" && has_raw_value

          if name_str == "initial_value"
            d["initialValue"] = RunarCompiler._initial_value_to_json(v)
            next
          end

          key = _snake_key(name_str)
          d[key] = _anf_to_camel_dict(v)
        end

        # Handle ANFValue which is a plain class, not a Struct
        d
      elsif obj.is_a?(RunarCompiler::IR::ANFValue)
        d = {}
        has_raw_value = false

        # The field list comes off the TYPE (ANFValue::FIELDS), not off a copy
        # kept here. N-094: this used to be a hand-maintained allowlist; when
        # sighash_flag was added to the type and not to the list, every
        # @sighash covenant emitted ANF with the mode silently missing.
        kind_val = obj.kind
        RunarCompiler::IR::ANFValue::FIELDS.each do |ivar_name|
          name_str = ivar_name.to_s
          next if IR_EXCLUDED_FIELDS.include?(name_str)

          v = obj.send(ivar_name)
          next if v.nil?

          if name_str == "raw_value"
            begin
              # JSON text from the frontend, the decoded value from the IR
              # loader (F-0251): the hex constant "3030" is not a number.
              decoded = !v.is_a?(String) || v == obj.const_string
              d["value"] = decoded ? v : JSON.parse(v)
            rescue JSON::ParserError, TypeError
              d["value"] = v
            end
            has_raw_value = true
            next
          end

          next if name_str == "value_ref" && has_raw_value

          # Auto-injected stateful-continuation marker: emit only on
          # +assert+ nodes and only when true so checked-in fold-OFF
          # goldens stay stable for developer asserts.
          if name_str == "is_auto_injected_state_check"
            next unless v == true && kind_val == "assert"
          end

          # F-0207: a loop start past 2**53 - 1 is an "Nn" string.
          if name_str == "start"
            d["start"] = RunarCompiler._initial_value_to_json(v)
            next
          end

          key = _snake_key(name_str)
          d[key] = _anf_to_camel_dict(v)
        end

        d
      elsif obj.is_a?(Array)
        obj.map { |item| _anf_to_camel_dict(item) }
      else
        obj
      end
    end
  end
end

# Run the CLI when this file is executed directly (e.g.
# `ruby -Ilib lib/runar_compiler/cli.rb --source ...`). When merely required
# as a library, defining the module is all that should happen.
RunarCompiler::CLI.run if $PROGRAM_NAME == __FILE__
