const runar = @import("runar");

pub const FungibleToken = struct {
    pub const Contract = runar.StatefulSmartContract;

    owner: runar.PubKey = runar.hexToBytes("000000000000000000000000000000000000000000000000000000000000000000"),
    balance: i64 = 0,
    mergeBalance: i64 = 0,
    tokenId: runar.ByteString,

    pub fn init(owner: runar.PubKey, balance: i64, mergeBalance: i64, tokenId: runar.ByteString) FungibleToken {
        return .{
            .owner = owner,
            .balance = balance,
            .mergeBalance = mergeBalance,
            .tokenId = tokenId,
        };
    }

    pub fn transfer(
        self: *FungibleToken,
        ctx: runar.StatefulContext,
        sig: runar.Sig,
        to: runar.PubKey,
        amount: i64,
        outputSatoshis: i64,
    ) void {
        runar.assert(runar.checkSig(sig, self.owner));
        runar.assert(outputSatoshis >= 1);
        const totalBalance = self.balance + self.mergeBalance;
        runar.assert(amount > 0);
        runar.assert(amount <= totalBalance);

        ctx.addOutput(outputSatoshis, .{ to, amount, 0 });
        if (amount < totalBalance) {
            ctx.addOutput(outputSatoshis, .{ self.owner, totalBalance - amount, 0 });
        }
    }

    pub fn send(self: *FungibleToken, ctx: runar.StatefulContext, sig: runar.Sig, to: runar.PubKey, outputSatoshis: i64) void {
        runar.assert(runar.checkSig(sig, self.owner));
        runar.assert(outputSatoshis >= 1);
        ctx.addOutput(outputSatoshis, .{ to, self.balance + self.mergeBalance, 0 });
    }

    // Companion-parent merge (W8 / SoloMerge): authenticates the companion
    // via otherParentTx (supported profile: the companion is output 0 or 1, and the parent has 1 to 3 inputs, each with an unlocking script of at most 65535 bytes; any other parent fails the walk). Input count is not identity. Pin:
    // packages/runar-testing/src/__tests__/w8-token-ft-solo-merge-known-broken.test.ts.
    //
    // Limits of the walk: a companion in output 1 needs an output 0 with a script of 253 to
    // 65535 bytes, as every token script has. Behind a shorter one, such as P2PKH, the
    // merge fails. Each merge puts the parent of the other input in its unlocking script,
    // so the scripts grow with every merge of a merged token. After a few merges in a row
    // the parent has an unlocking script longer than 65535 bytes and the next merge fails.
    // In both cases send the token to yourself first: the new UTXO is output 0 of a short
    // parent. transfer and send never walk a parent.
    //
    // Not checked: where a token came from. Anyone can deploy this script with any token id
    // and any balance, and merge accepts such a UTXO as a companion.
    pub fn merge(
        self: *FungibleToken,
        ctx: runar.StatefulContext,
        sig: runar.Sig,
        otherBalance: i64,
        allPrevouts: runar.ByteString,
        otherParentTx: runar.ByteString,
        outputSatoshis: i64,
    ) void {
        runar.assert(runar.checkSig(sig, self.owner));
        runar.assert(outputSatoshis >= 1);
        runar.assert(otherBalance >= 0);
        runar.assert(runar.len(self.tokenId) > 0);

        const pad00 = runar.num2bin(0, 1);
        runar.assert(runar.bytesEq(runar.hash256(allPrevouts), runar.extractHashPrevouts(ctx.txPreimage)));
        runar.assert(runar.len(allPrevouts) >= 72);

        const myOutpoint = runar.extractOutpoint(ctx.txPreimage);
        const firstOutpoint = runar.substr(allPrevouts, 0, 36);
        const secondOutpoint = runar.substr(allPrevouts, 36, 36);
        var companionOutpoint = firstOutpoint;
        if (runar.bytesEq(myOutpoint, firstOutpoint)) {
            companionOutpoint = secondOutpoint;
        } else {
            runar.assert(runar.bytesEq(myOutpoint, secondOutpoint));
        }
        const companionTxid = runar.substr(companionOutpoint, 0, 32);
        const companionVout = runar.bin2num(runar.cat(runar.substr(companionOutpoint, 32, 4), pad00));
        // transfer creates outputs 0 and 1; no method creates a token beyond them.
        runar.assert(companionVout <= 1);
        runar.assert(runar.bytesEq(runar.hash256(otherParentTx), companionTxid));

        // An unlocking script length is 1 byte, or 0xfd + LE16 for 253 to 65535 bytes.
        // 0xfe and 0xff are refused: read as a length they would put the walk inside
        // bytes the parent's spender chose.
        const inCount = runar.bin2num(runar.cat(runar.substr(otherParentTx, 4, 1), pad00));
        runar.assert(inCount >= 1);
        runar.assert(inCount <= 3);
        var off: i64 = 5;
        if (0 < inCount) {
            var sl = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 36, 1), pad00));
            runar.assert(sl <= 253);
            if (sl == 253) {
                sl = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 37, 2), pad00));
                runar.assert(sl >= 253);
                off = off + 2;
            }
            off = off + 36 + 1 + sl + 4;
        }
        if (1 < inCount) {
            var sl = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 36, 1), pad00));
            runar.assert(sl <= 253);
            if (sl == 253) {
                sl = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 37, 2), pad00));
                runar.assert(sl >= 253);
                off = off + 2;
            }
            off = off + 36 + 1 + sl + 4;
        }
        if (2 < inCount) {
            var sl = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 36, 1), pad00));
            runar.assert(sl <= 253);
            if (sl == 253) {
                sl = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 37, 2), pad00));
                runar.assert(sl >= 253);
                off = off + 2;
            }
            off = off + 36 + 1 + sl + 4;
        }
        const outCountMarker = runar.bin2num(runar.cat(runar.substr(otherParentTx, off, 1), pad00));
        var outCount = outCountMarker;
        var outCountSize: i64 = 1;
        if (outCountMarker == 253) {
            outCount = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 1, 2), pad00));
            runar.assert(outCount >= 253);
            outCountSize = 3;
        }
        if (outCountMarker == 254) {
            outCount = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 1, 4), pad00));
            runar.assert(outCount > 65535);
            outCountSize = 5;
        }
        if (outCountMarker == 255) {
            outCount = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 1, 8), pad00));
            runar.assert(outCount > 4294967295);
            outCountSize = 9;
        }
        runar.assert(outCount > companionVout);
        off = off + outCountSize;
        if (companionVout == 1) {
            // The companion is transfer's change output. Skip output 0, a token script.
            const recipientMarker = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 8, 1), pad00));
            runar.assert(recipientMarker == 253);
            const recipientLen = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 9, 2), pad00));
            off = off + 11 + recipientLen;
        }
        const marker = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 8, 1), pad00));
        runar.assert(marker == 253);
        const scriptLen = runar.bin2num(runar.cat(runar.substr(otherParentTx, off + 9, 2), pad00));
        const scriptStart = off + 11;
        runar.assert(runar.len(otherParentTx) >= scriptStart + scriptLen);
        const companionScript = runar.substr(otherParentTx, scriptStart, scriptLen);
        runar.assert(scriptLen > 49);
        // scriptCode starts after the OP_NOP OP_CODESEPARATOR prologue, so the companion's
        // prologue is checked on its own: 0x61ab read as a little-endian number is 43873.
        // Other bytes there could make a script that anyone can spend.
        const prologue = runar.bin2num(runar.cat(runar.substr(companionScript, 0, 2), pad00));
        runar.assert(prologue == 43873);

        const sc = runar.extractScriptCode(ctx.txPreimage);
        const scMarker = runar.bin2num(runar.cat(runar.substr(sc, 0, 1), pad00));
        runar.assert(scMarker == 253);
        const myBody = runar.substr(sc, 3, runar.len(sc) - 3);
        const companionBody = runar.substr(companionScript, 2, scriptLen - 2);
        runar.assert(runar.len(myBody) == runar.len(companionBody));
        runar.assert(runar.len(myBody) > 49);
        runar.assert(runar.bytesEq(runar.substr(myBody, 0, runar.len(myBody) - 49), runar.substr(companionBody, 0, runar.len(companionBody) - 49)));

        const otherPrimary = runar.bin2num(runar.cat(runar.substr(companionScript, scriptLen - 16, 8), pad00));
        const otherMerge = runar.bin2num(runar.cat(runar.substr(companionScript, scriptLen - 8, 8), pad00));
        runar.assert(otherPrimary + otherMerge == otherBalance);

        const myBalance = self.balance + self.mergeBalance;
        if (runar.bytesEq(myOutpoint, firstOutpoint)) {
            ctx.addOutput(outputSatoshis, .{ self.owner, myBalance, otherBalance });
        } else {
            ctx.addOutput(outputSatoshis, .{ self.owner, otherBalance, myBalance });
        }
    }
};
