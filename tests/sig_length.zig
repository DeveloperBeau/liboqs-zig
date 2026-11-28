//! Tests for how verify treats a signature of the wrong length, through the
//! core `oqs.Sig` and the typed `oqs.sig.*` wrappers.
//!
//! For SLH-DSA and CROSS, liboqs 0.16.0 reads signature bytes before it checks
//! the length. Every hostile signature here is its own exact allocation, so the
//! allocator's bounds are the bounds of the signature. `std.testing.allocator`
//! reports a leak or a double free. It does not report a read past the end of
//! an allocation unless the pointer faults, and the AddressSanitizer is not
//! available in this build. The empty signature faulting in liboqs without the
//! fix, and these tests passing with it, is the evidence. Every expected result
//! is written by hand: a hostile signature is false and a valid one is true.
//!
//! The random bytes come from the build's fuzz seed. It is printed only when a
//! test fails, and the run step carries it in its name.
const std = @import("std");
const oqs = @import("oqs");
const checks = @import("behaviour_checks");
const build_options = @import("build_options");

const a = std.testing.allocator;
const message = "the quick brown fox";

// The quick algorithms of each family that the stateless sample covers: two
// SLH-DSA sets that sign fast, one CROSS set, ML-DSA, Falcon, MAYO, OV, SNOVA
// and MQOM.
const sample = [_][:0]const u8{
    "SLH_DSA_PURE_SHA2_128F",
    "SLH_DSA_PURE_SHAKE_128F",
    "cross-rsdp-128-small",
    "ML-DSA-44",
    "Falcon-512",
    "MAYO-1",
    "OV-Is",
    "SNOVA_24_5_4",
    "mqom2_cat1_gf16_fast_r3",
};

fn prng(salt: u64) std.Random.DefaultPrng {
    return std.Random.DefaultPrng.init(@as(u64, build_options.fuzz_seed) ^ salt);
}

test "every sampled scheme rejects hostile signatures of every length in an exact allocation and still accepts a valid one" {
    errdefer std.debug.print("fuzz seed 0x{x}\n", .{@as(u64, build_options.fuzz_seed)});
    var rng = prng(0x51a1);
    for (sample) |name| {
        var sig = try oqs.Sig.init(a, name);
        defer sig.deinit();
        const kp = try sig.keypair();
        defer a.free(kp.public_key);
        defer a.free(kp.secret_key);
        const signature = try sig.sign(message, kp.secret_key);
        defer a.free(signature);
        try std.testing.expect(try sig.verify(message, signature, kp.public_key));
        try checks.checkHostileSignatures(a, name, rng.random(), sig, kp.public_key, message, signature);
    }
}

test "a valid context signature still verifies, and hostile signatures under a context are false, for ML-DSA-44 and SLH-DSA" {
    for ([_][:0]const u8{ "ML-DSA-44", "SLH_DSA_PURE_SHA2_128F", "SLH_DSA_PURE_SHAKE_128F" }) |name| {
        var sig = try oqs.Sig.init(a, name);
        defer sig.deinit();
        const kp = try sig.keypair();
        defer a.free(kp.public_key);
        defer a.free(kp.secret_key);
        const signature = try sig.signWithContext(message, "ctx", kp.secret_key);
        defer a.free(signature);
        try std.testing.expect(try sig.verifyWithContext(message, signature, "ctx", kp.public_key));
        try std.testing.expect(!try sig.verifyWithContext(message, signature, "other", kp.public_key));

        const max = sig.lengthSignatureMax();
        for ([_]usize{ 0, 1, max / 2, max - 1, max + 1, 2 * max }) |len| {
            const hostile = try a.alloc(u8, len);
            defer a.free(hostile);
            @memset(hostile, 0xA5);
            try std.testing.expect(!try sig.verifyWithContext(message, hostile, "ctx", kp.public_key));
        }
        // The valid signature cut one byte short, with its last byte just past the slice.
        const padded = try a.alloc(u8, max);
        defer a.free(padded);
        @memset(padded, 0);
        @memcpy(padded[0..signature.len], signature);
        try std.testing.expect(!try sig.verifyWithContext(message, padded[0 .. max - 1], "ctx", kp.public_key));
    }
}

test "the public key length is checked before the signature length" {
    var sig = try oqs.Sig.init(a, "SLH_DSA_PURE_SHA2_128F");
    defer sig.deinit();
    const kp = try sig.keypair();
    defer a.free(kp.public_key);
    defer a.free(kp.secret_key);
    const empty = try a.alloc(u8, 0);
    defer a.free(empty);
    const long = try a.alloc(u8, sig.lengthSignatureMax() + 1);
    defer a.free(long);
    for ([_][]const u8{ empty, long }) |hostile| {
        try std.testing.expectError(oqs.OqsError.InvalidKeySize, sig.verify(message, hostile, kp.public_key[1..]));
        try std.testing.expectError(oqs.OqsError.InvalidKeySize, sig.verifyWithContext(message, hostile, "", kp.public_key[1..]));
    }
}

test "verify returns OutOfMemory when the scratch copy of a short signature cannot be allocated, and not for an exact length one" {
    var sig = try oqs.Sig.init(a, "ML-DSA-44");
    defer sig.deinit();
    const kp = try sig.keypair();
    defer a.free(kp.public_key);
    defer a.free(kp.secret_key);
    const signature = try sig.sign(message, kp.secret_key);
    defer a.free(signature);
    const max = sig.lengthSignatureMax();

    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var broken = sig;
    broken.allocator = failing.allocator();
    const empty: []const u8 = &.{};
    try std.testing.expectError(oqs.OqsError.OutOfMemory, broken.verify(message, empty, kp.public_key));
    try std.testing.expectError(oqs.OqsError.OutOfMemory, broken.verifyWithContext(message, empty, "", kp.public_key));

    // A signature that is too long, or has the maximum length, needs no scratch.
    const full = try a.alloc(u8, max);
    defer a.free(full);
    @memset(full, 0x11);
    try std.testing.expect(!try broken.verify(message, full, kp.public_key));
    const long = try a.alloc(u8, max + 1);
    defer a.free(long);
    @memset(long, 0x11);
    try std.testing.expect(!try broken.verify(message, long, kp.public_key));
}

fn expectTypedRejects(comptime T: type) !void {
    var kp = try T.generateKeyPair(a);
    defer kp.public_key.deinit();
    defer kp.secret_key.deinit();
    var signature = try kp.secret_key.sign(message);
    defer signature.deinit();
    try std.testing.expect(try kp.public_key.isValidSignature(message, signature.bytes));
    try std.testing.expect(try kp.public_key.isValidSignatureWithContext(message, signature.bytes, ""));

    const max = T.signature_max_length;
    for ([_]usize{ 0, 1, max / 2, max - 1, max + 1, 2 * max }) |len| {
        const hostile = try a.alloc(u8, len);
        defer a.free(hostile);
        @memset(hostile, 0xA5);
        try std.testing.expect(!try kp.public_key.isValidSignature(message, hostile));
        try std.testing.expect(!try kp.public_key.isValidSignatureWithContext(message, hostile, ""));
    }
    const padded = try a.alloc(u8, max);
    defer a.free(padded);
    @memset(padded, 0);
    @memcpy(padded[0..signature.bytes.len], signature.bytes);
    try std.testing.expect(!try kp.public_key.isValidSignature(message, padded[0 .. max - 1]));
    try std.testing.expect(!try kp.public_key.isValidSignatureWithContext(message, padded[0 .. max - 1], ""));
}

test "typed isValidSignature and isValidSignatureWithContext reject hostile signatures and accept a valid one for every sampled scheme" {
    try expectTypedRejects(oqs.sig.SlhDsaPureSha2128f);
    try expectTypedRejects(oqs.sig.SlhDsaPureShake128f);
    try expectTypedRejects(oqs.sig.CrossRsdp128Small);
    try expectTypedRejects(oqs.sig.MlDsa44);
    try expectTypedRejects(oqs.sig.Falcon512);
    try expectTypedRejects(oqs.sig.Mayo1);
    try expectTypedRejects(oqs.sig.UovOvIs);
    try expectTypedRejects(oqs.sig.SnovaSNOVA2454);
    try expectTypedRejects(oqs.sig.MqomMqom2Cat1Gf16FastR3);
}

test "typed isValidSignatureWithContext rejects a hostile signature under a non-empty context for ML-DSA-44 and SLH-DSA" {
    inline for (.{ oqs.sig.MlDsa44, oqs.sig.SlhDsaPureSha2128f }) |T| {
        var kp = try T.generateKeyPair(a);
        defer kp.public_key.deinit();
        defer kp.secret_key.deinit();
        for ([_]usize{ 0, 1, T.signature_max_length - 1, T.signature_max_length + 1 }) |len| {
            const hostile = try a.alloc(u8, len);
            defer a.free(hostile);
            @memset(hostile, 0x5A);
            try std.testing.expect(!try kp.public_key.isValidSignatureWithContext(message, hostile, "ctx"));
        }
    }
}
