const runar = @import("runar");

// CompanionVerifier checks attributes of another input of the same transaction.
// It reads that input's parent transaction, which the BIP-143 preimage binds to
// this spend. The full explanation, with the limits of the pattern, is in
// examples/ts/companion-verifier/CompanionVerifier.runar.ts.
//
// This contract is input 0 and the companion is input 1. The companion must be
// output 0 or 1 of a parent with 1 to 3 inputs, each with an unlocking script of
// at most 65535 bytes.
//
// Not authenticated: anyone can deploy a genuine AttributedToken that names a
// public allowlisted attestor. The template hash proves which code the
// companion runs, not who issued it.
//
// The offsets, codePostLen and expectedTemplateHash come from the companion's
// artifact (resolveSlotLayout and computeTemplateHash in runar-sdk).
pub const CompanionVerifier = struct {
    pub const Contract = runar.StatefulSmartContract;

    owner: runar.PubKey = runar.hexToBytes("000000000000000000000000000000000000000000000000000000000000000000"),
    companionsVerified: i64 = 0,

    // Where the 33-byte attestor key and the 1-byte category opcode are in the
    // companion's script, and how much code follows the category.
    attestorOffset: runar.Readonly(i64),
    categoryOffset: runar.Readonly(i64),
    codePostLen: runar.Readonly(i64),
    // hash256 of the companion's code without those two slots.
    expectedTemplateHash: runar.Readonly(runar.Sha256),
    allowedAttestor1: runar.Readonly(runar.PubKey),
    allowedAttestor2: runar.Readonly(runar.PubKey),
    minAmount: runar.Readonly(i64),
    requiredCategory: runar.Readonly(i64),

    // Appended before every bin2num, so that a parsed number is never negative.
    pad00: runar.Readonly(runar.ByteString) = runar.hexToBytes("00"),

    pub fn init(
        owner: runar.PubKey,
        companionsVerified: i64,
        attestorOffset: i64,
        categoryOffset: i64,
        codePostLen: i64,
        expectedTemplateHash: runar.Sha256,
        allowedAttestor1: runar.PubKey,
        allowedAttestor2: runar.PubKey,
        minAmount: i64,
        requiredCategory: i64,
    ) CompanionVerifier {
        return .{
            .owner = owner,
            .companionsVerified = companionsVerified,
            .attestorOffset = attestorOffset,
            .categoryOffset = categoryOffset,
            .codePostLen = codePostLen,
            .expectedTemplateHash = expectedTemplateHash,
            .allowedAttestor1 = allowedAttestor1,
            .allowedAttestor2 = allowedAttestor2,
            .minAmount = minAmount,
            .requiredCategory = requiredCategory,
        };
    }

    // Terminal: this output is spent and has no successor.
    // allPrevouts:       the 36-byte outpoints of all inputs of this transaction
    // companionParentTx: the serialized parent transaction of input 1
    // expectedOutputs:   the serialized outputs of this transaction
    pub fn verifyCompanion(
        self: *const CompanionVerifier,
        ctx: runar.StatefulContext,
        sig: runar.Sig,
        allPrevouts: runar.ByteString,
        companionParentTx: runar.ByteString,
        expectedOutputs: runar.ByteString,
    ) void {
        runar.assert(runar.checkSig(sig, self.owner));

        // 1. Bind allPrevouts to the real spending tx.
        runar.assert(runar.bytesEq(runar.hash256(allPrevouts), runar.extractHashPrevouts(ctx.txPreimage)));
        runar.assert(runar.len(allPrevouts) >= 72); // at least: this input + the companion input

        // 2. Positional convention: I am input 0; the companion is input 1.
        const myOutpoint = runar.extractOutpoint(ctx.txPreimage);
        runar.assert(runar.bytesEq(runar.substr(allPrevouts, 0, 36), myOutpoint));
        const companionOutpoint = runar.substr(allPrevouts, 36, 36);
        const companionTxid = runar.substr(companionOutpoint, 0, 32);
        // vout must be 0 or 1 (sign-safe read of 4-byte LE)
        const companionVout = runar.bin2num(runar.cat(runar.substr(companionOutpoint, 32, 4), self.pad00));
        runar.assert(companionVout <= 1);

        // 3. Bind the supplied parent tx by hash. Internal byte order both sides; no reversal.
        runar.assert(runar.bytesEq(runar.hash256(companionParentTx), companionTxid));

        // 4. Walk to the companion output's locking script.
        // version(4) | inCount(varint) | inputs... | outCount(varint) | outputs... | locktime(4)
        // Bounded multi-input walk (1..3 inputs - the general profile). inCount is
        // a 1-byte varint by construction: >3 rejects, and a 0xfd/0xfe/0xff marker
        // byte reads as 253/254/255 which also rejects.
        const inCount = runar.bin2num(runar.cat(runar.substr(companionParentTx, 4, 1), self.pad00));
        runar.assert(inCount >= 1);
        runar.assert(inCount <= 3);
        // each input: outpoint(36) + scriptLen varint + script + sequence(4).
        // The varint is 1 byte, or 0xfd + LE16 for 253 to 65535 bytes (a covenant
        // spend, which carries its preimage). 0xfe and 0xff are refused.
        var off: i64 = 5;
        var i: i64 = 0;
        while (i < 3) : (i += 1) {
            if (i < inCount) {
                var sl = runar.bin2num(runar.cat(runar.substr(companionParentTx, off + 36, 1), self.pad00));
                runar.assert(sl <= 253);
                if (sl == 253) {
                    sl = runar.bin2num(runar.cat(runar.substr(companionParentTx, off + 37, 2), self.pad00));
                    runar.assert(sl >= 253);
                    off = off + 2;
                }
                off = off + 36 + 1 + sl + 4;
            }
        }
        // outputs section starts at off
        const outCountPrefix = runar.bin2num(runar.cat(runar.substr(companionParentTx, off, 1), self.pad00));
        runar.assert(outCountPrefix != 254);
        runar.assert(outCountPrefix != 255);
        var outHdr: i64 = 1;
        var outCount = outCountPrefix;
        if (outCountPrefix == 253) {
            outCount = runar.bin2num(runar.cat(runar.substr(companionParentTx, off + 1, 2), self.pad00));
            outHdr = 3;
        }
        runar.assert(outCount > companionVout);
        off = off + outHdr;
        if (companionVout == 1) {
            // The companion is split's change output. Skip output 0, a token script.
            const firstMarker = runar.bin2num(runar.cat(runar.substr(companionParentTx, off + 8, 1), self.pad00));
            runar.assert(firstMarker == 253);
            const firstLen = runar.bin2num(runar.cat(runar.substr(companionParentTx, off + 9, 2), self.pad00));
            off = off + 11 + firstLen;
        }
        // output = value(8) + scriptLen(varint) + script. Companion scripts are
        // >252B -> the varint MUST be 0xfd + LE16 (also rejects short scripts like P2PKH).
        const marker = runar.bin2num(runar.cat(runar.substr(companionParentTx, off + 8, 1), self.pad00));
        runar.assert(marker == 253);
        const scriptLen = runar.bin2num(runar.cat(runar.substr(companionParentTx, off + 9, 2), self.pad00));
        const scriptStart = off + 11;
        runar.assert(runar.len(companionParentTx) >= scriptStart + scriptLen);
        const companionScript = runar.substr(companionParentTx, scriptStart, scriptLen);

        // 5. Template identity: the companion IS an instance of the expected
        // contract. BOTH attribute slots are excised (33-byte attestor +
        // 1-byte category opcode), leaving a fixed-layout template.
        const codePre = runar.substr(companionScript, 0, self.attestorOffset);
        const codeMid = runar.substr(companionScript, self.attestorOffset + 33, self.categoryOffset - self.attestorOffset - 33);
        const codePost = runar.substr(companionScript, self.categoryOffset + 1, self.codePostLen);
        runar.assert(runar.bytesEq(runar.hash256(runar.cat(runar.cat(codePre, codeMid), codePost)), self.expectedTemplateHash));

        // 6. Attribute extraction + predicate.
        // 6a. Attestor allowlist membership (the worked predicate).
        const attestor = runar.substr(companionScript, self.attestorOffset, 33);
        runar.assert(runar.bytesEq(attestor, self.allowedAttestor1) or runar.bytesEq(attestor, self.allowedAttestor2));

        // 6b. Category enum: the baked slot is the single opcode OP_N (byte
        // 0x50 + N). Read the raw opcode byte sign-safely and require it to
        // encode exactly requiredCategory (1..16). NOTE: this slot is excised
        // from the template, so WITHOUT this check an attacker could plant
        // any byte here - the sign-safe read also defeats bytes >= 0x80.
        const catOp = runar.bin2num(runar.cat(runar.substr(companionScript, self.categoryOffset, 1), self.pad00));
        runar.assert(catOp == self.requiredCategory + 80);

        // 6c. Predicates over the companion's STATE region (fixed 8-byte LE
        // fields at the script tail: [.. owner(33) | amount(8) | status(8)]).
        // Sign-safe reads: an 8-byte LE value with its top bit set (e.g.
        // 2^63) would read NEGATIVE unpadded - the pad00 cat prevents it.
        const companionAmount = runar.bin2num(runar.cat(runar.substr(companionScript, scriptLen - 16, 8), self.pad00));
        const companionStatus = runar.bin2num(runar.cat(runar.substr(companionScript, scriptLen - 8, 8), self.pad00));
        runar.assert(companionStatus == 1); // must be Active (not Retired/Revoked)
        runar.assert(companionAmount >= self.minAmount);

        // 7. Terminal output binding: the spending tx's outputs are exactly the supplied set.
        runar.assert(runar.bytesEq(runar.hash256(expectedOutputs), runar.extractOutputHash(ctx.txPreimage)));
    }
};
