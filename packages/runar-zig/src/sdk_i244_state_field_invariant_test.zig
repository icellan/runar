//! #244: the SDK keeps `stateFields[].invariant`. Only a literal `true` sets it;
//! an absent flag (an older artifact, or a field that may change) reads as
//! false, and so does a malformed one.

const std = @import("std");
const types = @import("sdk_types.zig");

test "i244: the invariant flag of a state field is loaded" {
    var artifact = try types.RunarArtifact.fromJson(std.testing.allocator,
        \\{"contractName":"C","script":"51","abi":{"constructor":{"params":[]},"methods":[]},"stateFields":[
        \\{"name":"keep","type":"bigint","index":0,"ctorParamIndex":0,"invariant":true},
        \\{"name":"n","type":"bigint","index":1,"ctorParamIndex":1},
        \\{"name":"bad","type":"bigint","index":2,"ctorParamIndex":2,"invariant":"true"}]}
    );
    defer artifact.deinit();
    try std.testing.expect(artifact.state_fields[0].invariant);
    try std.testing.expect(!artifact.state_fields[1].invariant);
    try std.testing.expect(!artifact.state_fields[2].invariant);
}
