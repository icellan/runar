// Wave 73B: Go Compiler Multi-Language Pass 1–3 AST → Lean 4 Verified Pass 4–6 Bridge
//
// Parses, validates, typechecks, and expands fixed arrays on real Rúnar contracts
// (.runar.go, .runar.rs, .runar.ts, .runar.py, .runar.sol, .runar.move, .runar.rb,
// .runar.zig, .runar.java) using the REAL Go compiler frontend (`compilers/go/frontend`),
// serializes the post-Pass-3 AST directly into Lean's `Frontend.Json` schema, and
// invokes `frontendVerify --ast-json` + `--hex <expected-script.hex>` to prove
// byte-for-byte parity between Go Pass 1–3 + Lean verified Pass 4–6 and the
// checked-in conformance goldens.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/icellan/runar/compilers/go/frontend"
)

var byteTypes = map[string]bool{
	"ByteString":      true,
	"PubKey":          true,
	"Sig":             true,
	"Sha256":          true,
	"Ripemd160":       true,
	"Addr":            true,
	"SigHashPreimage": true,
	"Point":           true,
	"P256Point":       true,
	"P384Point":       true,
}

var byteReturningFuncs = map[string]bool{
	"sha256": true, "ripemd160": true, "hash160": true, "hash256": true,
	"cat": true, "substr": true, "left": true, "right": true,
	"split": true, "reverseBytes": true, "num2bin": true, "int2str": true,
	"toByteString": true, "pack": true,
	"sha256Compress": true, "sha256Finalize": true,
	"blake3Compress": true, "blake3Hash": true,
	"merkleRootSha256": true, "merkleRootHash256": true,
	"ecAdd": true, "ecMul": true, "ecMulGen": true, "ecNegate": true,
	"ecMakePoint": true, "ecEncodeCompressed": true,
	"p256Add": true, "p256Mul": true, "p256MulGen": true, "p256Negate": true,
	"p256EncodeCompressed": true,
	"p384Add": true, "p384Mul": true, "p384MulGen": true, "p384Negate": true,
	"p384EncodeCompressed": true,
	"extractOutputHash": true, "extractOutputs": true, "extractOutpoint": true,
	"extractHashPrevouts": true, "extractHashSequence": true,
	"extractScriptCode": true, "extractInputIndex": true,
	"buildChangeOutput": true, "computeStateOutput": true,
}

func typeNodeToString(t frontend.TypeNode) (string, error) {
	switch tv := t.(type) {
	case frontend.PrimitiveType:
		return tv.Name, nil
	case frontend.CustomType:
		return tv.Name, nil
	default:
		return "", fmt.Errorf("unsupported unexpanded type node: %T", t)
	}
}

func isByteExpr(e frontend.Expression, varTypes, propTypes map[string]string) bool {
	switch ev := e.(type) {
	case frontend.ByteStringLiteral:
		return true
	case frontend.Identifier:
		return byteTypes[varTypes[ev.Name]]
	case frontend.PropertyAccessExpr:
		return byteTypes[propTypes[ev.Property]]
	case frontend.CallExpr:
		if id, ok := ev.Callee.(frontend.Identifier); ok {
			return byteReturningFuncs[id.Name]
		}
		if pa, ok := ev.Callee.(frontend.PropertyAccessExpr); ok && pa.Property == "getStateScript" {
			return true
		}
		if me, ok := ev.Callee.(frontend.MemberExpr); ok {
			if id, ok := me.Object.(frontend.Identifier); ok && id.Name == "this" && me.Property == "getStateScript" {
				return true
			}
		}
		return false
	case frontend.BinaryExpr:
		if ev.OperandType != nil && *ev.OperandType == frontend.OperandBytes {
			return true
		}
		switch ev.Op {
		case "+", "&", "|", "^", "<<", ">>":
			return isByteExpr(ev.Left, varTypes, propTypes) || isByteExpr(ev.Right, varTypes, propTypes)
		}
		return false
	case frontend.UnaryExpr:
		if ev.OperandType != nil && *ev.OperandType == frontend.OperandBytes {
			return true
		}
		if ev.Op == "~" {
			return isByteExpr(ev.Operand, varTypes, propTypes)
		}
		return false
	case frontend.TernaryExpr:
		return isByteExpr(ev.Consequent, varTypes, propTypes) || isByteExpr(ev.Alternate, varTypes, propTypes)
	default:
		return false
	}
}

func copyMapStr(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func copyMapBool(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func flattenAddOutputArgs(args []frontend.Expression) []frontend.Expression {
	if len(args) == 2 {
		if al, ok := args[1].(frontend.ArrayLiteralExpr); ok {
			out := make([]frontend.Expression, 0, 1+len(al.Elements))
			out = append(out, args[0])
			out = append(out, al.Elements...)
			return out
		}
	}
	return args
}

func serializeExpr(
	e frontend.Expression,
	stateful bool,
	varTypes, propTypes map[string]string,
	methodNames map[string]bool,
	sighashFlag *int,
	shadowedLocals map[string]bool,
	isPublic bool,
) (map[string]any, error) {
	switch ev := e.(type) {
	case frontend.BigIntLiteral:
		return map[string]any{"kind": "intLit", "value": ev.Value.String()}, nil
	case frontend.BoolLiteral:
		return map[string]any{"kind": "boolLit", "value": ev.Value}, nil
	case frontend.ByteStringLiteral:
		return map[string]any{"kind": "bytesLit", "value": ev.Value}, nil
	case frontend.Identifier:
		name := ev.Name
		if shadowedLocals[name] {
			return map[string]any{"kind": "var", "name": name + "@local"}, nil
		}
		if _, inVar := varTypes[name]; !inVar {
			if _, inProp := propTypes[name]; inProp {
				return map[string]any{"kind": "prop", "name": name}, nil
			}
		}
		return map[string]any{"kind": "var", "name": name}, nil
	case frontend.PropertyAccessExpr:
		if stateful && ev.Property == "txPreimage" {
			if isPublic {
				return map[string]any{"kind": "var", "name": "txPreimage"}, nil
			}
			return map[string]any{"kind": "prop", "name": "txPreimage"}, nil
		}
		return map[string]any{"kind": "prop", "name": ev.Property}, nil
	case frontend.BinaryExpr:
		if ev.Op == "&&" || ev.Op == "||" {
			leftJ, err := serializeExpr(ev.Left, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
			if err != nil {
				return nil, err
			}
			rightJ, err := serializeExpr(ev.Right, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
			if err != nil {
				return nil, err
			}
			constant := map[string]any{"kind": "boolLit", "value": ev.Op == "||"}
			thenExpr, elseExpr := rightJ, constant
			if ev.Op == "||" {
				thenExpr, elseExpr = constant, rightJ
			}
			return map[string]any{
				"kind":     "ternary",
				"cond":     leftJ,
				"thenExpr": thenExpr,
				"elseExpr": elseExpr,
			}, nil
		}
		leftJ, err := serializeExpr(ev.Left, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		rightJ, err := serializeExpr(ev.Right, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		byteOp := (ev.OperandType != nil && *ev.OperandType == frontend.OperandBytes) ||
			isByteExpr(ev.Left, varTypes, propTypes) ||
			isByteExpr(ev.Right, varTypes, propTypes)
		out := map[string]any{
			"kind":  "binOp",
			"op":    ev.Op,
			"left":  leftJ,
			"right": rightJ,
		}
		if byteOp && (ev.Op == "===" || ev.Op == "!==" || ev.Op == "+" || ev.Op == "&" ||
			ev.Op == "|" || ev.Op == "^" || ev.Op == "<<" || ev.Op == ">>") {
			out["resultType"] = "bytes"
		} else {
			switch ev.Op {
			case "+", "-", "*", "/", "%", "<", "<=", ">", ">=", "===", "!==", "<<", ">>", "&", "|", "^":
				out["resultType"] = "bigint"
			}
		}
		return out, nil
	case frontend.UnaryExpr:
		if ev.Op == "-" {
			if bi, ok := ev.Operand.(frontend.BigIntLiteral); ok {
				neg := new(big.Int).Neg(bi.Value)
				return map[string]any{"kind": "intLit", "value": neg.String()}, nil
			}
		}
		opJ, err := serializeExpr(ev.Operand, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		byteOp := (ev.OperandType != nil && *ev.OperandType == frontend.OperandBytes) ||
			(ev.Op == "~" && isByteExpr(ev.Operand, varTypes, propTypes))
		out := map[string]any{
			"kind":    "unaryOp",
			"op":      ev.Op,
			"operand": opJ,
		}
		if byteOp {
			out["resultType"] = "bytes"
		} else if ev.Op == "-" || ev.Op == "~" {
			out["resultType"] = "bigint"
		}
		return out, nil
	case frontend.TernaryExpr:
		cJ, err := serializeExpr(ev.Condition, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		tJ, err := serializeExpr(ev.Consequent, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		eJ, err := serializeExpr(ev.Alternate, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		return map[string]any{"kind": "ternary", "cond": cJ, "thenExpr": tJ, "elseExpr": eJ}, nil
	case frontend.ArrayLiteralExpr:
		elems := make([]map[string]any, 0, len(ev.Elements))
		for _, el := range ev.Elements {
			elJ, err := serializeExpr(el, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
			if err != nil {
				return nil, err
			}
			elems = append(elems, elJ)
		}
		return map[string]any{"kind": "arrayLit", "elems": elems}, nil
	case frontend.CallExpr:
		if id, ok := ev.Callee.(frontend.Identifier); ok {
			if id.Name == "toByteString" && len(ev.Args) == 1 {
				if bs, ok := ev.Args[0].(frontend.ByteStringLiteral); ok {
					return map[string]any{"kind": "bytesLit", "value": bs.Value}, nil
				}
			}
			if stateful && id.Name == "continuationAmount" && len(ev.Args) == 0 {
				return map[string]any{"kind": "var", "name": "_newAmount"}, nil
			}
			if stateful && id.Name == "currentBlockHeight" && len(ev.Args) == 0 {
				return map[string]any{"kind": "currentBlockHeight", "usePropPreimage": !isPublic}, nil
			}
			if stateful && id.Name == "checkPreimage" && len(ev.Args) == 1 {
				preJ, err := serializeExpr(ev.Args[0], stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
				if err != nil {
					return nil, err
				}
				out := map[string]any{"kind": "checkPreimage", "preimage": preJ}
				if sighashFlag != nil && *sighashFlag != 0x41 {
					out["sighashFlag"] = *sighashFlag
				}
				return out, nil
			}
			args := make([]map[string]any, 0, len(ev.Args))
			for _, a := range ev.Args {
				aJ, err := serializeExpr(a, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
				if err != nil {
					return nil, err
				}
				args = append(args, aJ)
			}
			if methodNames[id.Name] {
				return map[string]any{"kind": "methodCall", "method": id.Name, "args": args}, nil
			}
			return map[string]any{"kind": "call", "func": id.Name, "args": args}, nil
		}
		if pa, ok := ev.Callee.(frontend.PropertyAccessExpr); ok {
			if stateful && pa.Property == "getStateScript" {
				return map[string]any{"kind": "getStateScript"}, nil
			}
			args := make([]map[string]any, 0, len(ev.Args))
			for _, a := range ev.Args {
				aJ, err := serializeExpr(a, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
				if err != nil {
					return nil, err
				}
				args = append(args, aJ)
			}
			return map[string]any{"kind": "methodCall", "method": pa.Property, "args": args}, nil
		}
		if me, ok := ev.Callee.(frontend.MemberExpr); ok {
			if id, ok := me.Object.(frontend.Identifier); ok && id.Name == "this" {
				if stateful && me.Property == "getStateScript" {
					return map[string]any{"kind": "getStateScript"}, nil
				}
				args := make([]map[string]any, 0, len(ev.Args))
				for _, a := range ev.Args {
					aJ, err := serializeExpr(a, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
					if err != nil {
						return nil, err
					}
					args = append(args, aJ)
				}
				return map[string]any{"kind": "methodCall", "method": me.Property, "args": args}, nil
			}
		}
		return nil, fmt.Errorf("unsupported CallExpr callee: %T", ev.Callee)
	default:
		return nil, fmt.Errorf("unsupported Expression kind: %T", e)
	}
}

func extractForBounds(s frontend.ForStmt) (string, *big.Int, int, *big.Int, error) {
	iterVar := s.Init.Name
	initLit, ok := s.Init.Init.(frontend.BigIntLiteral)
	if !ok {
		return "", nil, 0, nil, fmt.Errorf("for loop init must be bigint literal")
	}
	start := initLit.Value
	cond, ok := s.Condition.(frontend.BinaryExpr)
	if !ok {
		return "", nil, 0, nil, fmt.Errorf("for loop condition must be binary expr")
	}
	leftID, ok := cond.Left.(frontend.Identifier)
	rightLit, ok2 := cond.Right.(frontend.BigIntLiteral)
	if !ok || leftID.Name != iterVar || !ok2 {
		return "", nil, 0, nil, fmt.Errorf("for loop condition must compare iterVar against bigint literal")
	}
	limit := rightLit.Value
	step := big.NewInt(1)
	switch upd := s.Update.(type) {
	case frontend.ExpressionStmt:
		switch upd.Expr.(type) {
		case frontend.IncrementExpr:
			step = big.NewInt(1)
		case frontend.DecrementExpr:
			step = big.NewInt(-1)
		default:
			return "", nil, 0, nil, fmt.Errorf("unsupported for update expr: %T", upd.Expr)
		}
	case frontend.AssignmentStmt:
		if bin, ok := upd.Value.(frontend.BinaryExpr); ok {
			if rLit, ok := bin.Right.(frontend.BigIntLiteral); ok {
				if bin.Op == "+" {
					step = new(big.Int).Set(rLit.Value)
				} else if bin.Op == "-" {
					step = new(big.Int).Neg(rLit.Value)
				} else {
					return "", nil, 0, nil, fmt.Errorf("unsupported for update op: %s", bin.Op)
				}
			} else {
				return "", nil, 0, nil, fmt.Errorf("for update rhs not literal")
			}
		} else {
			return "", nil, 0, nil, fmt.Errorf("unsupported for update assignment")
		}
	default:
		return "", nil, 0, nil, fmt.Errorf("unsupported for update stmt: %T", s.Update)
	}
	var countBig *big.Int
	zero := big.NewInt(0)
	one := big.NewInt(1)
	if step.Sign() > 0 {
		switch cond.Op {
		case "<":
			if limit.Cmp(start) > 0 {
				diff := new(big.Int).Sub(limit, start)
				diff.Add(diff, step)
				diff.Sub(diff, one)
				countBig = new(big.Int).Div(diff, step)
			} else {
				countBig = zero
			}
		case "<=":
			if limit.Cmp(start) >= 0 {
				diff := new(big.Int).Sub(limit, start)
				countBig = new(big.Int).Add(new(big.Int).Div(diff, step), one)
			} else {
				countBig = zero
			}
		default:
			return "", nil, 0, nil, fmt.Errorf("unsupported ascending for cond op: %s", cond.Op)
		}
	} else {
		negStep := new(big.Int).Neg(step)
		switch cond.Op {
		case ">":
			if start.Cmp(limit) > 0 {
				diff := new(big.Int).Sub(start, limit)
				diff.Add(diff, negStep)
				diff.Sub(diff, one)
				countBig = new(big.Int).Div(diff, negStep)
			} else {
				countBig = zero
			}
		case ">=":
			if start.Cmp(limit) >= 0 {
				diff := new(big.Int).Sub(start, limit)
				countBig = new(big.Int).Add(new(big.Int).Div(diff, negStep), one)
			} else {
				countBig = zero
			}
		default:
			return "", nil, 0, nil, fmt.Errorf("unsupported descending for cond op: %s", cond.Op)
		}
	}
	return iterVar, start, int(countBig.Int64()), step, nil
}

type extraParam struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

func serializeStmts(
	stmts []frontend.Statement,
	stateful bool,
	varTypes, propTypes map[string]string,
	methodNames map[string]bool,
	bindsOutpoint bool,
	sighashFlag *int,
	shadowedLocals map[string]bool,
	extraParams *[]extraParam,
	committedSerialisedOutputs *bool,
	isPublic bool,
) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(stmts))
	for _, s := range stmts {
		// extractPrevOutputScript(idx, expectedHash)
		if vd, ok := s.(frontend.VariableDeclStmt); ok && stateful {
			if ce, ok := vd.Init.(frontend.CallExpr); ok {
				if id, ok := ce.Callee.(frontend.Identifier); ok && id.Name == "extractPrevOutputScript" && len(ce.Args) == 2 {
					if idxLit, ok := ce.Args[0].(frontend.BigIntLiteral); ok {
						idx := idxLit.Value.String()
						witnessName := "_prevOutScript_" + idx
						if extraParams != nil {
							found := false
							for _, ep := range *extraParams {
								if ep.Name == witnessName {
									found = true
									break
								}
							}
							if !found {
								*extraParams = append(*extraParams, extraParam{Name: witnessName, Type: "ByteString"})
							}
						}
						varTypes[witnessName] = "ByteString"
						targetName := vd.Name
						if _, exists := propTypes[vd.Name]; exists {
							targetName = vd.Name + "@local"
							shadowedLocals[vd.Name] = true
						}
						varTypes[vd.Name] = "ByteString"
						expHashJ, err := serializeExpr(ce.Args[1], stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
						if err != nil {
							return nil, err
						}
						tmpW := "__intent_prev_" + idx
						tmpH := "__intent_exph_" + idx
						out = append(out,
							map[string]any{"kind": "varDecl", "name": tmpW, "init": map[string]any{"kind": "var", "name": witnessName}},
							map[string]any{"kind": "varDecl", "name": tmpH, "init": expHashJ},
							map[string]any{
								"kind": "assert",
								"cond": map[string]any{
									"kind":       "binOp",
									"op":         "===",
									"left":       map[string]any{"kind": "call", "func": "hash256", "args": []map[string]any{{"kind": "var", "name": tmpW}}},
									"right":      map[string]any{"kind": "var", "name": tmpH},
									"resultType": "bytes",
								},
							},
							map[string]any{"kind": "varDecl", "name": targetName, "init": map[string]any{"kind": "var", "name": tmpW}},
						)
						continue
					}
				}
			}
		}
		// requireOutputP2PKH(idx, pkh, amount)
		if es, ok := s.(frontend.ExpressionStmt); ok && stateful {
			if ce, ok := es.Expr.(frontend.CallExpr); ok {
				if id, ok := ce.Callee.(frontend.Identifier); ok && id.Name == "requireOutputP2PKH" && len(ce.Args) == 3 {
					if idxLit, ok := ce.Args[0].(frontend.BigIntLiteral); ok {
						if extraParams != nil {
							found := false
							for _, ep := range *extraParams {
								if ep.Name == "_serialisedOutputs" {
									found = true
									break
								}
							}
							if !found {
								*extraParams = append(*extraParams, extraParam{Name: "_serialisedOutputs", Type: "ByteString"})
							}
						}
						varTypes["_serialisedOutputs"] = "ByteString"
						if committedSerialisedOutputs != nil && !*committedSerialisedOutputs {
							*committedSerialisedOutputs = true
							out = append(out, map[string]any{
								"kind": "assert",
								"cond": map[string]any{
									"kind":       "binOp",
									"op":         "===",
									"left":       map[string]any{"kind": "call", "func": "hash256", "args": []map[string]any{{"kind": "var", "name": "_serialisedOutputs"}}},
									"right":      map[string]any{"kind": "call", "func": "extractOutputHash", "args": []map[string]any{{"kind": "var", "name": "txPreimage"}}},
									"resultType": "bytes",
								},
							})
						}
						pkhJ, err := serializeExpr(ce.Args[1], stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
						if err != nil {
							return nil, err
						}
						amtJ, err := serializeExpr(ce.Args[2], stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
						if err != nil {
							return nil, err
						}
						idNum := len(out)
						pkhVar := fmt.Sprintf("__intent_pkh_%d", idNum)
						amtBinVar := fmt.Sprintf("__intent_amtbin_%d", idNum)
						preVar := fmt.Sprintf("__intent_pre_%d", idNum)
						sufVar := fmt.Sprintf("__intent_suf_%d", idNum)
						expVar := fmt.Sprintf("__intent_p2pkh_%d", idNum)
						off := new(big.Int).Mul(idxLit.Value, big.NewInt(34)).String()
						out = append(out,
							map[string]any{"kind": "varDecl", "name": pkhVar, "init": pkhJ},
							map[string]any{"kind": "varDecl", "name": amtBinVar, "init": map[string]any{"kind": "call", "func": "num2bin", "args": []map[string]any{amtJ, {"kind": "intLit", "value": "8"}}}},
							map[string]any{"kind": "varDecl", "name": preVar, "init": map[string]any{"kind": "bytesLit", "value": "1976a914"}},
							map[string]any{"kind": "varDecl", "name": sufVar, "init": map[string]any{"kind": "bytesLit", "value": "88ac"}},
							map[string]any{
								"kind": "varDecl",
								"name": expVar,
								"init": map[string]any{
									"kind": "call",
									"func": "cat",
									"args": []map[string]any{
										{
											"kind": "call",
											"func": "cat",
											"args": []map[string]any{
												{"kind": "call", "func": "cat", "args": []map[string]any{{"kind": "var", "name": amtBinVar}, {"kind": "var", "name": preVar}}},
												{"kind": "var", "name": pkhVar},
											},
										},
										{"kind": "var", "name": sufVar},
									},
								},
							},
							map[string]any{
								"kind": "assert",
								"cond": map[string]any{
									"kind": "binOp",
									"op":   "===",
									"left": map[string]any{
										"kind": "call",
										"func": "substr",
										"args": []map[string]any{
											{"kind": "var", "name": "_serialisedOutputs"},
											{"kind": "intLit", "value": off},
											{"kind": "intLit", "value": "34"},
										},
									},
									"right":      map[string]any{"kind": "var", "name": expVar},
									"resultType": "bytes",
								},
							},
						)
						continue
					}
				}
			}
		}
		sj, err := serializeStmt(s, stateful, varTypes, propTypes, methodNames, bindsOutpoint, sighashFlag, shadowedLocals, extraParams, committedSerialisedOutputs, isPublic)
		if err != nil {
			return nil, err
		}
		out = append(out, sj)
	}
	return out, nil
}

func serializeStatefulMethodStmt(
	methodName string,
	callArgs []frontend.Expression,
	varTypes, propTypes map[string]string,
	methodNames map[string]bool,
	bindsOutpoint bool,
	sighashFlag *int,
	shadowedLocals map[string]bool,
	isPublic bool,
) (map[string]any, bool, error) {
	switch methodName {
	case "addOutput":
		flatArgs := flattenAddOutputArgs(callArgs)
		if len(flatArgs) >= 1 {
			satsJ, err := serializeExpr(flatArgs[0], true, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
			if err != nil {
				return nil, true, err
			}
			svs := make([]map[string]any, 0, len(flatArgs))
			for _, a := range flatArgs[1:] {
				aJ, err := serializeExpr(a, true, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
				if err != nil {
					return nil, true, err
				}
				svs = append(svs, aJ)
			}
			if bindsOutpoint {
				preArg := map[string]any{"kind": "prop", "name": "txPreimage"}
				if isPublic {
					preArg = map[string]any{"kind": "var", "name": "txPreimage"}
				}
				svs = append(svs, map[string]any{
					"kind": "call",
					"func": "sha256",
					"args": []map[string]any{{
						"kind": "call",
						"func": "extractOutpoint",
						"args": []map[string]any{preArg},
					}},
				})
			}
			return map[string]any{"kind": "addOutput", "satoshis": satsJ, "stateValues": svs}, true, nil
		}
	case "addRawOutput":
		if len(callArgs) == 2 {
			satsJ, err := serializeExpr(callArgs[0], true, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
			if err != nil {
				return nil, true, err
			}
			sbJ, err := serializeExpr(callArgs[1], true, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
			if err != nil {
				return nil, true, err
			}
			return map[string]any{"kind": "addRawOutput", "satoshis": satsJ, "scriptBytes": sbJ}, true, nil
		}
	case "addDataOutput":
		if len(callArgs) == 2 {
			satsJ, err := serializeExpr(callArgs[0], true, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
			if err != nil {
				return nil, true, err
			}
			sbJ, err := serializeExpr(callArgs[1], true, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
			if err != nil {
				return nil, true, err
			}
			return map[string]any{"kind": "addDataOutput", "satoshis": satsJ, "scriptBytes": sbJ}, true, nil
		}
	default:
		if methodName != "getStateScript" {
			args := make([]map[string]any, 0, len(callArgs))
			for _, a := range callArgs {
				aJ, err := serializeExpr(a, true, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
				if err != nil {
					return nil, true, err
				}
				args = append(args, aJ)
			}
			return map[string]any{"kind": "callMethod", "method": methodName, "args": args}, true, nil
		}
	}
	return nil, false, nil
}

func serializeStmt(
	s frontend.Statement,
	stateful bool,
	varTypes, propTypes map[string]string,
	methodNames map[string]bool,
	bindsOutpoint bool,
	sighashFlag *int,
	shadowedLocals map[string]bool,
	extraParams *[]extraParam,
	committedSerialisedOutputs *bool,
	isPublic bool,
) (map[string]any, error) {
	switch sv := s.(type) {
	case frontend.VariableDeclStmt:
		initJ, err := serializeExpr(sv.Init, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		if sv.Type != nil {
			ts, err := typeNodeToString(sv.Type)
			if err != nil {
				return nil, err
			}
			varTypes[sv.Name] = ts
		} else if isByteExpr(sv.Init, varTypes, propTypes) {
			varTypes[sv.Name] = "ByteString"
		} else {
			varTypes[sv.Name] = "bigint"
		}
		declName := sv.Name
		if _, exists := propTypes[sv.Name]; exists {
			declName = sv.Name + "@local"
			shadowedLocals[sv.Name] = true
		}
		return map[string]any{"kind": "varDecl", "name": declName, "init": initJ}, nil
	case frontend.AssignmentStmt:
		valJ, err := serializeExpr(sv.Value, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		if id, ok := sv.Target.(frontend.Identifier); ok {
			nm := id.Name
			if shadowedLocals[nm] {
				return map[string]any{"kind": "assign", "name": nm + "@local", "value": valJ}, nil
			}
			if _, inVar := varTypes[nm]; !inVar {
				if _, inProp := propTypes[nm]; inProp {
					if !stateful {
						return nil, fmt.Errorf("property mutation %q in stateless contract", nm)
					}
					return map[string]any{"kind": "updateProp", "name": nm, "value": valJ}, nil
				}
			}
			return map[string]any{"kind": "assign", "name": nm, "value": valJ}, nil
		}
		if pa, ok := sv.Target.(frontend.PropertyAccessExpr); ok {
			if !stateful {
				return nil, fmt.Errorf("property mutation %q in stateless contract", pa.Property)
			}
			return map[string]any{"kind": "updateProp", "name": pa.Property, "value": valJ}, nil
		}
		return nil, fmt.Errorf("unsupported assignment target: %T", sv.Target)
	case frontend.IfStmt:
		condJ, err := serializeExpr(sv.Condition, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		var thenComm, elseComm *bool
		if committedSerialisedOutputs != nil {
			tv := *committedSerialisedOutputs
			ev := *committedSerialisedOutputs
			thenComm = &tv
			elseComm = &ev
		}
		thenJ, err := serializeStmts(sv.Then, stateful, copyMapStr(varTypes), propTypes, methodNames, bindsOutpoint, sighashFlag, copyMapBool(shadowedLocals), extraParams, thenComm, isPublic)
		if err != nil {
			return nil, err
		}
		elseJ, err := serializeStmts(sv.Else, stateful, copyMapStr(varTypes), propTypes, methodNames, bindsOutpoint, sighashFlag, copyMapBool(shadowedLocals), extraParams, elseComm, isPublic)
		if err != nil {
			return nil, err
		}
		return map[string]any{"kind": "ifStmt", "cond": condJ, "thenBody": thenJ, "elseBody": elseJ}, nil
	case frontend.ForStmt:
		iterVar, start, count, step, err := extractForBounds(sv)
		if err != nil {
			return nil, err
		}
		bodyVT := copyMapStr(varTypes)
		bodyVT[iterVar] = "bigint"
		bodyJ, err := serializeStmts(sv.Body, stateful, bodyVT, propTypes, methodNames, bindsOutpoint, sighashFlag, copyMapBool(shadowedLocals), extraParams, committedSerialisedOutputs, isPublic)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"kind":    "forLoop",
			"iterVar": iterVar,
			"start":   start.String(),
			"count":   count,
			"step":    step.String(),
			"body":    bodyJ,
		}, nil
	case frontend.ReturnStmt:
		if sv.Value == nil {
			return nil, fmt.Errorf("empty return statement unsupported")
		}
		// Ruby implicit-return wraps a trailing void call (`assert(...)`, `addOutput(...)`, etc.)
		// in a ReturnStmt; lower those directly as statements identically to Go's anf_lower.go.
		if ce, ok := sv.Value.(frontend.CallExpr); ok {
			if id, ok := ce.Callee.(frontend.Identifier); ok {
				if id.Name == "assert" && len(ce.Args) == 1 {
					cJ, err := serializeExpr(ce.Args[0], stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
					if err != nil {
						return nil, err
					}
					return map[string]any{"kind": "assert", "cond": cJ}, nil
				}
				if stateful && (id.Name == "addOutput" || id.Name == "addRawOutput" || id.Name == "addDataOutput") {
					if res, handled, err := serializeStatefulMethodStmt(id.Name, ce.Args, varTypes, propTypes, methodNames, bindsOutpoint, sighashFlag, shadowedLocals, isPublic); handled {
						return res, err
					}
				}
			}
			if stateful {
				if pa, ok := ce.Callee.(frontend.PropertyAccessExpr); ok &&
					(pa.Property == "addOutput" || pa.Property == "addRawOutput" || pa.Property == "addDataOutput") {
					if res, handled, err := serializeStatefulMethodStmt(pa.Property, ce.Args, varTypes, propTypes, methodNames, bindsOutpoint, sighashFlag, shadowedLocals, isPublic); handled {
						return res, err
					}
				}
				if me, ok := ce.Callee.(frontend.MemberExpr); ok {
					if id, ok := me.Object.(frontend.Identifier); ok && id.Name == "this" &&
						(me.Property == "addOutput" || me.Property == "addRawOutput" || me.Property == "addDataOutput") {
						if res, handled, err := serializeStatefulMethodStmt(me.Property, ce.Args, varTypes, propTypes, methodNames, bindsOutpoint, sighashFlag, shadowedLocals, isPublic); handled {
							return res, err
						}
					}
				}
			}
		}
		valJ, err := serializeExpr(sv.Value, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		return map[string]any{"kind": "returnStmt", "expr": valJ}, nil
	case frontend.ExpressionStmt:
		expr := sv.Expr
		if inc, ok := expr.(frontend.IncrementExpr); ok && stateful {
			if pa, ok := inc.Operand.(frontend.PropertyAccessExpr); ok {
				return map[string]any{
					"kind": "updateProp",
					"name": pa.Property,
					"value": map[string]any{
						"kind":       "binOp",
						"op":         "+",
						"left":       map[string]any{"kind": "prop", "name": pa.Property},
						"right":      map[string]any{"kind": "intLit", "value": "1"},
						"resultType": "bigint",
					},
				}, nil
			}
		}
		if dec, ok := expr.(frontend.DecrementExpr); ok && stateful {
			if pa, ok := dec.Operand.(frontend.PropertyAccessExpr); ok {
				return map[string]any{
					"kind": "updateProp",
					"name": pa.Property,
					"value": map[string]any{
						"kind":       "binOp",
						"op":         "-",
						"left":       map[string]any{"kind": "prop", "name": pa.Property},
						"right":      map[string]any{"kind": "intLit", "value": "1"},
						"resultType": "bigint",
					},
				}, nil
			}
		}
		if ce, ok := expr.(frontend.CallExpr); ok {
			if id, ok := ce.Callee.(frontend.Identifier); ok {
				if id.Name == "asm" && len(ce.Args) == 3 {
					bLit, ok0 := ce.Args[0].(frontend.ByteStringLiteral)
					inLit, ok1 := ce.Args[1].(frontend.BigIntLiteral)
					outLit, ok2 := ce.Args[2].(frontend.BigIntLiteral)
					if ok0 && ok1 && ok2 {
						return map[string]any{
							"kind":     "rawScript",
							"bytes":    bLit.Value,
							"inArity":  int(inLit.Value.Int64()),
							"outArity": int(outLit.Value.Int64()),
						}, nil
					}
				}
				if id.Name == "assert" && len(ce.Args) == 1 {
					cJ, err := serializeExpr(ce.Args[0], stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
					if err != nil {
						return nil, err
					}
					return map[string]any{"kind": "assert", "cond": cJ}, nil
				}
				if stateful && (id.Name == "addOutput" || id.Name == "addRawOutput" || id.Name == "addDataOutput" || methodNames[id.Name]) {
					if res, handled, err := serializeStatefulMethodStmt(id.Name, ce.Args, varTypes, propTypes, methodNames, bindsOutpoint, sighashFlag, shadowedLocals, isPublic); handled {
						return res, err
					}
				}
			}
			if stateful {
				if pa, ok := ce.Callee.(frontend.PropertyAccessExpr); ok {
					if res, handled, err := serializeStatefulMethodStmt(pa.Property, ce.Args, varTypes, propTypes, methodNames, bindsOutpoint, sighashFlag, shadowedLocals, isPublic); handled {
						return res, err
					}
				}
				if me, ok := ce.Callee.(frontend.MemberExpr); ok {
					if id, ok := me.Object.(frontend.Identifier); ok && id.Name == "this" {
						if res, handled, err := serializeStatefulMethodStmt(me.Property, ce.Args, varTypes, propTypes, methodNames, bindsOutpoint, sighashFlag, shadowedLocals, isPublic); handled {
							return res, err
						}
					}
				}
			}
		}
		eJ, err := serializeExpr(expr, stateful, varTypes, propTypes, methodNames, sighashFlag, shadowedLocals, isPublic)
		if err != nil {
			return nil, err
		}
		return map[string]any{"kind": "exprStmt", "expr": eJ}, nil
	default:
		return nil, fmt.Errorf("unsupported Statement kind: %T", s)
	}
}

func exprCallsCheckPreimage(e frontend.Expression) bool {
	switch ev := e.(type) {
	case frontend.CallExpr:
		if id, ok := ev.Callee.(frontend.Identifier); ok && id.Name == "checkPreimage" {
			return true
		}
		for _, a := range ev.Args {
			if exprCallsCheckPreimage(a) {
				return true
			}
		}
	case frontend.BinaryExpr:
		return exprCallsCheckPreimage(ev.Left) || exprCallsCheckPreimage(ev.Right)
	case frontend.UnaryExpr:
		return exprCallsCheckPreimage(ev.Operand)
	case frontend.TernaryExpr:
		return exprCallsCheckPreimage(ev.Condition) || exprCallsCheckPreimage(ev.Consequent) || exprCallsCheckPreimage(ev.Alternate)
	case frontend.ArrayLiteralExpr:
		for _, el := range ev.Elements {
			if exprCallsCheckPreimage(el) {
				return true
			}
		}
	}
	return false
}

func stmtsCallCheckPreimage(stmts []frontend.Statement) bool {
	for _, s := range stmts {
		switch sv := s.(type) {
		case frontend.VariableDeclStmt:
			if exprCallsCheckPreimage(sv.Init) {
				return true
			}
		case frontend.AssignmentStmt:
			if exprCallsCheckPreimage(sv.Value) {
				return true
			}
		case frontend.IfStmt:
			if exprCallsCheckPreimage(sv.Condition) || stmtsCallCheckPreimage(sv.Then) || stmtsCallCheckPreimage(sv.Else) {
				return true
			}
		case frontend.ForStmt:
			if stmtsCallCheckPreimage(sv.Body) {
				return true
			}
		case frontend.ReturnStmt:
			if sv.Value != nil && exprCallsCheckPreimage(sv.Value) {
				return true
			}
		case frontend.ExpressionStmt:
			if exprCallsCheckPreimage(sv.Expr) {
				return true
			}
		}
	}
	return false
}

func serializeContractAST(c *frontend.ContractNode) (bool, map[string]any, error) {
	isStatefulClass := c.ParentClass == "StatefulSmartContract"
	usesManualPreimage := false
	if !isStatefulClass {
		for _, m := range c.Methods {
			if stmtsCallCheckPreimage(m.Body) {
				usesManualPreimage = true
				break
			}
		}
	}
	stateful := isStatefulClass || usesManualPreimage
	propTypes := make(map[string]string, len(c.Properties))
	hasMutableState := false
	bindsOutpoint := false
	var embedAlwaysFields []frontend.PropertyNode
	propsJSON := make([]map[string]any, 0, len(c.Properties))
	for _, p := range c.Properties {
		ts, err := typeNodeToString(p.Type)
		if err != nil {
			return false, nil, err
		}
		propTypes[p.Name] = ts
		if !p.Readonly {
			hasMutableState = true
		}
		if isStatefulClass && p.Name == frontend.TwinBindingField {
			bindsOutpoint = true
		}
		if p.Readonly && p.EmbedAlways {
			embedAlwaysFields = append(embedAlwaysFields, p)
		}
		pj := map[string]any{
			"name":     p.Name,
			"type":     ts,
			"readonly": p.Readonly,
		}
		if p.Initializer != nil {
			switch iv := p.Initializer.(type) {
			case frontend.BigIntLiteral:
				pj["initialValue"] = iv.Value.String() + "n"
			case frontend.UnaryExpr:
				if iv.Op == "-" {
					if bi, ok := iv.Operand.(frontend.BigIntLiteral); ok {
						pj["initialValue"] = new(big.Int).Neg(bi.Value).String() + "n"
					}
				}
			case frontend.BoolLiteral:
				pj["initialValue"] = iv.Value
			case frontend.ByteStringLiteral:
				pj["initialValue"] = iv.Value
			case frontend.CallExpr:
				if id, ok := iv.Callee.(frontend.Identifier); ok && id.Name == "toByteString" && len(iv.Args) == 1 {
					if bs, ok := iv.Args[0].(frontend.ByteStringLiteral); ok {
						pj["initialValue"] = bs.Value
					}
				}
			}
		}
		propsJSON = append(propsJSON, pj)
	}

	methodNames := make(map[string]bool, len(c.Methods))
	for _, m := range c.Methods {
		methodNames[m.Name] = true
	}
	var effects frontend.SideEffectSummary
	if isStatefulClass {
		effects = frontend.ComputeSideEffectSummary(c)
	}
	embedInjected := false
	methodsJSON := make([]map[string]any, 0, len(c.Methods))
	for _, m := range c.Methods {
		varTypes := make(map[string]string, len(m.Params))
		paramsJSON := make([]map[string]any, 0, len(m.Params))
		for _, pr := range m.Params {
			ts, err := typeNodeToString(pr.Type)
			if err != nil {
				return false, nil, err
			}
			varTypes[pr.Name] = ts
			paramsJSON = append(paramsJSON, map[string]any{"name": pr.Name, "type": ts})
		}
		var extras []extraParam
		committed := false
		isPub := m.Visibility == "public"
		bodyStmts, err := serializeStmts(m.Body, stateful, varTypes, propTypes, methodNames, bindsOutpoint, m.SighashType, map[string]bool{}, &extras, &committed, isPub)
		if err != nil {
			return false, nil, fmt.Errorf("method %s: %w", m.Name, err)
		}
		if isPub && !embedInjected && len(embedAlwaysFields) > 0 {
			embedInjected = true
			preserve := make([]map[string]any, 0, len(embedAlwaysFields))
			for _, f := range embedAlwaysFields {
				preserve = append(preserve, map[string]any{
					"kind": "exprStmt",
					"expr": map[string]any{"kind": "prop", "name": f.Name},
				})
			}
			bodyStmts = append(preserve, bodyStmts...)
		}
		mj := map[string]any{
			"name":     m.Name,
			"params":   paramsJSON,
			"body":     bodyStmts,
			"isPublic": isPub,
		}
		if len(extras) > 0 {
			mj["extraParams"] = extras
		}
		if isStatefulClass && isPub {
			eff := effects[m.Name]
			sh := frontend.SighashDefault
			if m.SighashType != nil {
				sh = *m.SighashType
			}
			shape := frontend.ContinuationShapeForSighash(eff, sh)
			isSingle := m.SighashType != nil && *m.SighashType == 0x43
			if shape.IsTerminal {
				if !hasMutableState {
					mj["continuation"] = "autoTerminalNoState"
				} else if isSingle {
					mj["continuation"] = "autoTerminalSingle"
				} else {
					mj["continuation"] = "autoTerminal"
				}
			} else if eff.HasStateOutput {
				if isSingle {
					mj["continuation"] = "autoMultiOutputSingle"
				} else {
					mj["continuation"] = "autoMultiOutput"
				}
			} else {
				if isSingle {
					mj["continuation"] = "autoSingleForkId"
				} else {
					mj["continuation"] = "autoWithChange"
				}
				if bindsOutpoint {
					mj["hasReplayGuard"] = true
				}
			}
		} else if usesManualPreimage && isPub {
			mj["continuation"] = "manual"
		}
		methodsJSON = append(methodsJSON, mj)
	}

	return stateful, map[string]any{
		"contractName": c.Name,
		"properties":   propsJSON,
		"methods":      methodsJSON,
	}, nil
}

func runGoPass1To3(srcPath string) (bool, []byte, error) {
	srcBytes, err := os.ReadFile(srcPath)
	if err != nil {
		return false, nil, err
	}
	parseRes := frontend.ParseSource(srcBytes, srcPath)
	if len(parseRes.Errors) > 0 || parseRes.Contract == nil {
		if len(parseRes.Errors) > 0 {
			return false, nil, fmt.Errorf("parse: %s", parseRes.Errors[0].Message)
		}
		return false, nil, fmt.Errorf("parse: no contract found")
	}
	valRes := frontend.Validate(parseRes.Contract)
	if len(valRes.Errors) > 0 {
		return false, nil, fmt.Errorf("validate: %s", valRes.Errors[0].Message)
	}
	tcRes := frontend.TypeCheck(parseRes.Contract)
	if len(tcRes.Errors) > 0 {
		return false, nil, fmt.Errorf("typecheck: %s", tcRes.Errors[0].Message)
	}
	expRes := frontend.ExpandFixedArrays(frontend.InjectContinuationBinding(parseRes.Contract))
	if len(expRes.Errors) > 0 {
		return false, nil, fmt.Errorf("expandFixedArrays: %s", expRes.Errors[0].Message)
	}
	stateful, astObj, err := serializeContractAST(expRes.Contract)
	if err != nil {
		return false, nil, fmt.Errorf("serialize: %w", err)
	}
	bs, err := json.Marshal(astObj)
	if err != nil {
		return false, nil, err
	}
	return stateful, bs, nil
}

type sourceManifest struct {
	Sources map[string]string `json:"sources"`
}

func main() {
	srcFlag := flag.String("source", "", "single source file to run through Go Pass 1-3 and emit Lean Frontend.Json")
	outFlag := flag.String("out", "", "output JSON path for --source mode")
	conformanceDir := flag.String("conformance-dir", "", "conformance/tests directory for corpus sweep")
	frontendVerifyBin := flag.String("frontend-verify", "", "path to Lean frontendVerify binary")
	extsFlag := flag.String("exts", ".runar.go,.runar.rs,.runar.ts,.runar.py,.runar.sol,.runar.move,.runar.rb,.runar.zig,.runar.java", "comma-separated source extensions")
	verboseSkips := flag.Bool("verbose-skips", false, "print every skipped pair with its exact reason")
	flag.Parse()

	if *srcFlag != "" {
		stateful, bs, err := runGoPass1To3(*srcFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			os.Exit(1)
		}
		if *outFlag != "" {
			if err := os.WriteFile(*outFlag, bs, 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "write failed: %v\n", err)
				os.Exit(1)
			}
			if stateful {
				fmt.Println("stateful")
			} else {
				fmt.Println("stateless")
			}
		} else {
			fmt.Println(string(bs))
		}
		return
	}

	if *conformanceDir == "" || *frontendVerifyBin == "" {
		fmt.Fprintln(os.Stderr, "Usage: pass3-ast-bridge --conformance-dir <dir> --frontend-verify <bin> [--exts .runar.go,...]")
		os.Exit(2)
	}

	exts := strings.Split(*extsFlag, ",")
	entries, err := os.ReadDir(*conformanceDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read conformance dir: %v\n", err)
		os.Exit(1)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	tmpDir, err := os.MkdirTemp("", "runar-go-ast-bridge-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mktemp: %v\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(tmpDir)

	type extStats struct {
		eligible int
		passed   int
		skipped  int
		failed   int
		skipByCat map[string]int
		skips    []string
		failures []string
	}
	statsByExt := make(map[string]*extStats)
	for _, ext := range exts {
		statsByExt[ext] = &extStats{skipByCat: make(map[string]int)}
	}

	totalEligible := 0
	totalPassed := 0
	totalSkipped := 0
	totalFailed := 0
	totalSkipByCat := make(map[string]int)

	type workItem struct {
		fixture string
		ext     string
		srcPath string
		expHex  string
	}
	var items []workItem

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		fixDir := filepath.Join(*conformanceDir, e.Name())
		hexPath := filepath.Join(fixDir, "expected-script.hex")
		if _, err := os.Stat(hexPath); err != nil {
			continue
		}
		// Skip fixtures > 100 KB hex (multi-MB crypto contracts verified directly at ANF level by runarVerify)
		hexInfo, err := os.Stat(hexPath)
		if err != nil || hexInfo.Size() > 200000 {
			continue
		}
		expHexBytes, err := os.ReadFile(hexPath)
		if err != nil {
			continue
		}
		expHex := strings.TrimSpace(string(expHexBytes))

		// Discover sources via source.json or direct files in fixture directory
		sources := make(map[string]string)
		if sjBytes, err := os.ReadFile(filepath.Join(fixDir, "source.json")); err == nil {
			var sm sourceManifest
			if json.Unmarshal(sjBytes, &sm) == nil {
				for ext, rel := range sm.Sources {
					sources[ext] = filepath.Clean(filepath.Join(fixDir, rel))
				}
			}
		}
		if files, err := os.ReadDir(fixDir); err == nil {
			for _, f := range files {
				if f.IsDir() {
					continue
				}
				for _, ext := range exts {
					if strings.HasSuffix(f.Name(), ext) {
						if _, ok := sources[ext]; !ok {
							sources[ext] = filepath.Join(fixDir, f.Name())
						}
					}
				}
			}
		}

		for _, ext := range exts {
			srcPath, ok := sources[ext]
			if !ok {
				continue
			}
			if _, err := os.Stat(srcPath); err != nil {
				continue
			}
			items = append(items, workItem{fixture: e.Name(), ext: ext, srcPath: srcPath, expHex: expHex})
		}
	}

	var mu sync.Mutex
	jobs := make(chan workItem, len(items))
	for _, it := range items {
		statsByExt[it.ext].eligible++
		totalEligible++
		jobs <- it
	}
	close(jobs)

	workers := runtime.NumCPU()
	if workers > 8 {
		workers = 8
	}
	if workers < 1 {
		workers = 1
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range jobs {
				stateful, astBytes, err := runGoPass1To3(it.srcPath)
				if err != nil {
					cat := "other"
					msg := err.Error()
					if idx := strings.Index(msg, ":"); idx > 0 {
						cat = msg[:idx]
					}
					mu.Lock()
					st := statsByExt[it.ext]
					st.skipped++
					st.skipByCat[cat]++
					st.skips = append(st.skips, fmt.Sprintf("%s (%s): %s", it.fixture, it.ext, msg))
					totalSkipped++
					totalSkipByCat[cat]++
					mu.Unlock()
					continue
				}
				astPath := filepath.Join(tmpDir, it.fixture+it.ext+".ast.json")
				if err := os.WriteFile(astPath, astBytes, 0o644); err != nil {
					mu.Lock()
					st := statsByExt[it.ext]
					st.failed++
					totalFailed++
					st.failures = append(st.failures, fmt.Sprintf("%s (%s): write ast: %v", it.fixture, it.ext, err))
					mu.Unlock()
					continue
				}
				args := []string{"--ast-json", astPath, "--hex", it.expHex}
				if stateful {
					args = append(args, "--stateful")
				}
				cmd := exec.Command(*frontendVerifyBin, args...)
				outBytes, runErr := cmd.CombinedOutput()
				mu.Lock()
				st := statsByExt[it.ext]
				if runErr != nil {
					outStr := strings.TrimSpace(string(outBytes))
					if outStr == "" {
						outStr = runErr.Error()
					}
					// Wave 78C: NEVER silently downgrade any frontendVerify failure/crash to a skip!
					st.failed++
					totalFailed++
					st.failures = append(st.failures, fmt.Sprintf("%s (%s): frontendVerify failed (%v): %s", it.fixture, it.ext, runErr, outStr))
				} else {
					st.passed++
					totalPassed++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	fmt.Printf("Go Multi-Language Pass 1–3 → Lean Verified Pass 4–6 Bridge: %d/%d eligible byte-exact + certified (%d Go Pass 1-3 skipped, %d failed)\n",
		totalPassed, totalEligible, totalSkipped, totalFailed)
	if totalSkipped > 0 {
		cats := make([]string, 0, len(totalSkipByCat))
		for c := range totalSkipByCat {
			cats = append(cats, c)
		}
		sort.Strings(cats)
		parts := make([]string, 0, len(cats))
		for _, c := range cats {
			parts = append(parts, fmt.Sprintf("%s=%d", c, totalSkipByCat[c]))
		}
		fmt.Printf("  Skip breakdown (Go frontend Pass 1-3 / AST serializer): %s\n", strings.Join(parts, ", "))
	}
	for _, ext := range exts {
		st := statsByExt[ext]
		fmt.Printf("  %-12s : %3d/%3d byte-exact + certified (%2d skipped, %d failed)\n", ext, st.passed, st.eligible, st.skipped, st.failed)
		if *verboseSkips {
			sort.Strings(st.skips)
			for _, sk := range st.skips {
				fmt.Printf("    SKIP: %s\n", sk)
			}
		}
		sort.Strings(st.failures)
		for _, f := range st.failures {
			fmt.Printf("    FAIL: %s\n", f)
		}
	}
	if totalFailed > 0 || totalPassed == 0 {
		os.Exit(1)
	}
}
