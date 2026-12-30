const runar = @import("runar");

// AttributedToken is a token whose attributes are part of its locking script,
// so that CompanionVerifier can check them by reading the token's parent
// transaction. The full explanation is in
// examples/ts/companion-verifier/AttributedToken.runar.ts.
//
// attestor and category are on-chain because revoke reads them. batchId is read
// by no method, so the compiler removes it.
//
// Not authenticated: whoever deploys the token chooses attestor, amount and
// status. The attestor key can revoke the token. It does not prove that the
// attestor issued it.
//
// Status: 1 = Active, 3 = Retired, 4 = Revoked. category must be 1 to 16 at
// deployment; the script checks only that it is at least 1.
pub const AttributedToken = struct {
    pub const Contract = runar.StatefulSmartContract;

    owner: runar.PubKey = runar.hexToBytes("000000000000000000000000000000000000000000000000000000000000000000"),
    amount: i64 = 0,
    status: i64 = 0,

    attestor: runar.Readonly(runar.PubKey),
    category: runar.Readonly(i64),
    batchId: runar.Readonly(runar.ByteString),

    pub fn init(
        owner: runar.PubKey,
        amount: i64,
        status: i64,
        attestor: runar.PubKey,
        category: i64,
        batchId: runar.ByteString,
    ) AttributedToken {
        return .{
            .owner = owner,
            .amount = amount,
            .status = status,
            .attestor = attestor,
            .category = category,
            .batchId = batchId,
        };
    }

    // One token to a new owner.
    pub fn transfer(self: *AttributedToken, ctx: runar.StatefulContext, sig: runar.Sig, to: runar.PubKey, outputSatoshis: i64) void {
        runar.assert(runar.checkSig(sig, self.owner));
        runar.assert(self.status == 1);
        runar.assert(outputSatoshis >= 1);

        ctx.addOutput(outputSatoshis, .{ to, self.amount, self.status });
    }

    // The recipient gets splitAmount and the owner keeps the rest.
    pub fn split(
        self: *AttributedToken,
        ctx: runar.StatefulContext,
        sig: runar.Sig,
        to: runar.PubKey,
        splitAmount: i64,
        outputSatoshis: i64,
    ) void {
        runar.assert(runar.checkSig(sig, self.owner));
        runar.assert(self.status == 1);
        runar.assert(outputSatoshis >= 1);
        runar.assert(splitAmount > 0);
        runar.assert(splitAmount < self.amount);

        ctx.addOutput(outputSatoshis, .{ to, splitAmount, self.status });
        ctx.addOutput(outputSatoshis, .{ self.owner, self.amount - splitAmount, self.status });
    }

    // Active to Retired. Owner and amount stay as the record.
    pub fn retire(self: *AttributedToken, ctx: runar.StatefulContext, sig: runar.Sig, outputSatoshis: i64) void {
        runar.assert(runar.checkSig(sig, self.owner));
        runar.assert(self.status == 1);
        runar.assert(outputSatoshis >= 1);

        ctx.addOutput(outputSatoshis, .{ self.owner, self.amount, 3 });
    }

    // Active to Revoked, by the attestor. Reading attestor and category here is
    // what puts both in the locking script.
    pub fn revoke(self: *AttributedToken, ctx: runar.StatefulContext, sig: runar.Sig, outputSatoshis: i64) void {
        runar.assert(runar.checkSig(sig, self.attestor));
        runar.assert(self.category >= 1);
        runar.assert(self.status == 1);
        runar.assert(outputSatoshis >= 1);

        ctx.addOutput(outputSatoshis, .{ self.owner, self.amount, 4 });
    }
};
