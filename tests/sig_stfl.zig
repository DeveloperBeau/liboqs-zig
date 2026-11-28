//! Behavioral tests for the stateful signature core (XMSS, XMSS^MT and LMS)
//! under the system RNG. Every expected value is written out by hand from the
//! parameter sets in RFC 8391 (XMSS) and RFC 8554 (LMS), not read back from
//! liboqs. This module must never call seedKat.
//!
//! The exercised variants are the smallest of each family, so keygen and
//! signing stay fast in Debug builds. XMSS-SHA2_10_256 is the lowest XMSS
//! height. XMSSMT-SHA2_20/4_256 splits its height into four layers of 5, so
//! keygen builds only small trees. LMS_SHA256_H5_W8 is the lowest LMS height.
//! The LMS exhaustion test uses LMS_SHA256_H5_W1, because liboqs rebuilds the
//! LMS tree on every signature and Winternitz 1 makes that the cheapest. The
//! XMSS exhaustion test uses XMSS-SHA2_10_256, the lowest XMSS height.
const std = @import("std");
const oqs = @import("oqs");
const build_options = @import("build_options");

// All 70 stateful variants that liboqs 0.16.0 defines, written out by hand.
const stfl_names = [_][:0]const u8{
    "XMSS-SHA2_10_256",
    "XMSS-SHA2_16_256",
    "XMSS-SHA2_20_256",
    "XMSS-SHAKE_10_256",
    "XMSS-SHAKE_16_256",
    "XMSS-SHAKE_20_256",
    "XMSS-SHA2_10_512",
    "XMSS-SHA2_16_512",
    "XMSS-SHA2_20_512",
    "XMSS-SHAKE_10_512",
    "XMSS-SHAKE_16_512",
    "XMSS-SHAKE_20_512",
    "XMSS-SHA2_10_192",
    "XMSS-SHA2_16_192",
    "XMSS-SHA2_20_192",
    "XMSS-SHAKE256_10_192",
    "XMSS-SHAKE256_16_192",
    "XMSS-SHAKE256_20_192",
    "XMSS-SHAKE256_10_256",
    "XMSS-SHAKE256_16_256",
    "XMSS-SHAKE256_20_256",
    "XMSSMT-SHA2_20/2_256",
    "XMSSMT-SHA2_20/4_256",
    "XMSSMT-SHA2_40/2_256",
    "XMSSMT-SHA2_40/4_256",
    "XMSSMT-SHA2_40/8_256",
    "XMSSMT-SHA2_60/3_256",
    "XMSSMT-SHA2_60/6_256",
    "XMSSMT-SHA2_60/12_256",
    "XMSSMT-SHAKE_20/2_256",
    "XMSSMT-SHAKE_20/4_256",
    "XMSSMT-SHAKE_40/2_256",
    "XMSSMT-SHAKE_40/4_256",
    "XMSSMT-SHAKE_40/8_256",
    "XMSSMT-SHAKE_60/3_256",
    "XMSSMT-SHAKE_60/6_256",
    "XMSSMT-SHAKE_60/12_256",
    "LMS_SHA256_H5_W1",
    "LMS_SHA256_H5_W2",
    "LMS_SHA256_H5_W4",
    "LMS_SHA256_H5_W8",
    "LMS_SHA256_H10_W1",
    "LMS_SHA256_H10_W2",
    "LMS_SHA256_H10_W4",
    "LMS_SHA256_H10_W8",
    "LMS_SHA256_H15_W1",
    "LMS_SHA256_H15_W2",
    "LMS_SHA256_H15_W4",
    "LMS_SHA256_H15_W8",
    "LMS_SHA256_H20_W1",
    "LMS_SHA256_H20_W2",
    "LMS_SHA256_H20_W4",
    "LMS_SHA256_H20_W8",
    "LMS_SHA256_H25_W1",
    "LMS_SHA256_H25_W2",
    "LMS_SHA256_H25_W4",
    "LMS_SHA256_H25_W8",
    "LMS_SHA256_H5_W8_H5_W8",
    "LMS_SHA256_H10_W4_H5_W8",
    "LMS_SHA256_H10_W8_H5_W8",
    "LMS_SHA256_H10_W2_H10_W2",
    "LMS_SHA256_H10_W4_H10_W4",
    "LMS_SHA256_H10_W8_H10_W8",
    "LMS_SHA256_H15_W8_H5_W8",
    "LMS_SHA256_H15_W8_H10_W8",
    "LMS_SHA256_H15_W8_H15_W8",
    "LMS_SHA256_H20_W8_H5_W8",
    "LMS_SHA256_H20_W8_H10_W8",
    "LMS_SHA256_H20_W8_H15_W8",
    "LMS_SHA256_H20_W8_H20_W8",
};

/// Hand-written sizes and counts for one exercised variant.
const Expected = struct {
    name: [:0]const u8,
    public_key: usize,
    signature: usize,
    // liboqs counts signatures up to the highest index, so a tree of height h
    // reports 2^h - 1 (xmss_total_signatures and the hash-sigs max_count).
    sigs_total: u64,
    // Where the big-endian signature index sits in a signature, and its width.
    index_offset: usize,
    index_len: usize,

    /// Reads the signature index from the bytes, as the RFC layout places it.
    fn index(self: Expected, signature: []const u8) u64 {
        var value: u64 = 0;
        for (signature[self.index_offset..][0..self.index_len]) |byte| value = (value << 8) | byte;
        return value;
    }
};

// XMSS-SHA2_10_256 (n = 32, len = 67, h = 10): pk = 4 (OID) + 32 (root) +
// 32 (seed) = 68. sig = 4 (index) + 32 (R) + 67 * 32 (WOTS) + 10 * 32 (path) = 2500.
// The index is the first 4 bytes.
const xmss_h10 = Expected{ .name = "XMSS-SHA2_10_256", .public_key = 68, .signature = 2500, .sigs_total = 1023, .index_offset = 0, .index_len = 4 };

// XMSSMT-SHA2_20/4_256 (h = 20, d = 4, layers of height 5): pk = 68.
// sig = 3 (index) + 32 (R) + 4 * (67 * 32 + 5 * 32) = 9251.
// The index is the first ceil(20 / 8) = 3 bytes.
const xmssmt_h20_4 = Expected{ .name = "XMSSMT-SHA2_20/4_256", .public_key = 68, .signature = 9251, .sigs_total = 1048575, .index_offset = 0, .index_len = 3 };

// LMS_SHA256_H5_W8 as one-level HSS (n = 32, p = 34, h = 5):
// pk = 4 (levels) + 4 (LMS type) + 4 (OTS type) + 16 (I) + 32 (T) = 60.
// sig = 4 (Nspk) + 4 (q) + 4 (OTS type) + 32 (C) + 34 * 32 (y) + 4 (LMS type) + 5 * 32 (path) = 1296.
// The index q is the 4 bytes after Nspk.
const lms_h5_w8 = Expected{ .name = "LMS_SHA256_H5_W8", .public_key = 60, .signature = 1296, .sigs_total = 31, .index_offset = 4, .index_len = 4 };

// LMS_SHA256_H5_W1 (p = 265): pk = 60. sig = 4 + 4 + 4 + 32 + 265 * 32 + 4 + 5 * 32 = 8688.
const lms_h5_w1 = Expected{ .name = "LMS_SHA256_H5_W1", .public_key = 60, .signature = 8688, .sigs_total = 31, .index_offset = 4, .index_len = 4 };

const exercised = [_]Expected{ xmss_h10, xmssmt_h20_4, lms_h5_w8 };

const message = "the quick brown fox";

/// One algorithm with one fresh key pair, released together.
const Fixture = struct {
    sig: oqs.SigStfl,
    public_key: []u8,
    secret_key: oqs.SigStflSecretKey,

    fn init(name: [:0]const u8) !Fixture {
        var sig = try oqs.SigStfl.init(std.testing.allocator, name);
        errdefer sig.deinit();
        const kp = try sig.keypair();
        return .{ .sig = sig, .public_key = kp.public_key, .secret_key = kp.secret_key };
    }

    fn deinit(self: *Fixture) void {
        std.testing.allocator.free(self.public_key);
        self.secret_key.deinit();
        self.sig.deinit();
    }
};

test "all 70 stateful variants report enabled and the count is 70" {
    try std.testing.expectEqual(@as(usize, 70), stfl_names.len);
    for (stfl_names) |name| {
        if (!oqs.Registry.isSigStflEnabled(name)) {
            std.debug.print("stateful variant not enabled: {s}\n", .{name});
            return error.TestExpectedEqual;
        }
    }
    try std.testing.expectEqual(@as(usize, 70), oqs.Registry.enabledSigStflCount());
}

test "Registry.isSigStflEnabled is false for a stateless and an unknown name" {
    try std.testing.expect(!oqs.Registry.isSigStflEnabled("ML-DSA-65"));
    try std.testing.expect(!oqs.Registry.isSigStflEnabled("XMSS-NOT-A-VARIANT"));
}

test "stateless signature count is unchanged by the stateful families" {
    // 221 signature variants were enabled before the stateful families. They
    // live in a separate liboqs registry and must not appear in it.
    try std.testing.expectEqual(@as(usize, 221), oqs.Registry.enabledSigCount());
}

test "each family round trips: keygen, two signatures at different indices, both verify, hand-written lengths" {
    for (exercised) |e| {
        var f = try Fixture.init(e.name);
        defer f.deinit();
        try std.testing.expectEqual(e.public_key, f.sig.lengthPublicKey());
        try std.testing.expectEqual(e.signature, f.sig.lengthSignatureMax());
        try std.testing.expectEqual(e.public_key, f.public_key.len);

        const s1 = try f.sig.sign(message, &f.secret_key);
        defer std.testing.allocator.free(s1);
        try std.testing.expectEqual(e.signature, s1.len);
        try std.testing.expect(try f.sig.verify(message, s1, f.public_key));

        // The second signature uses the next index, so it differs and verifies too.
        const s2 = try f.sig.sign(message, &f.secret_key);
        defer std.testing.allocator.free(s2);
        try std.testing.expect(!std.mem.eql(u8, s1, s2));
        try std.testing.expect(try f.sig.verify(message, s2, f.public_key));
    }
}

test "sigsTotal is 2^h - 1 and sigsRemaining drops by exactly one per signature" {
    for (exercised) |e| {
        var f = try Fixture.init(e.name);
        defer f.deinit();
        try std.testing.expectEqual(e.sigs_total, try f.sig.sigsTotal(f.secret_key));
        try std.testing.expectEqual(e.sigs_total, try f.sig.sigsRemaining(f.secret_key));
        var i: u64 = 1;
        while (i <= 3) : (i += 1) {
            const s = try f.sig.sign(message, &f.secret_key);
            std.testing.allocator.free(s);
            try std.testing.expectEqual(e.sigs_total - i, try f.sig.sigsRemaining(f.secret_key));
            try std.testing.expectEqual(e.sigs_total, try f.sig.sigsTotal(f.secret_key));
        }
    }
}

// liboqs makes sigsTotal + 1 signatures per key. The last one is made when
// sigsRemaining already reads 0. The expected values below are what liboqs
// 0.16.0 does through this wrapper, checked by hand before they were written.
test "LMS_SHA256_H5_W1 makes 32 signatures, the 32nd at sigsRemaining 0 verifies, then the counts are unreadable and sign fails with KeyExhausted" {
    var f = try Fixture.init(lms_h5_w1.name);
    defer f.deinit();
    try std.testing.expectEqual(lms_h5_w1.signature, f.sig.lengthSignatureMax());
    var i: u64 = 0;
    while (i < 32) : (i += 1) {
        // Reads 31, 30, ..., 1, 0 before each signature.
        try std.testing.expectEqual(31 - i, try f.sig.sigsRemaining(f.secret_key));
        try std.testing.expectEqual(@as(u64, 31), try f.sig.sigsTotal(f.secret_key));
        const s = try f.sig.sign(message, &f.secret_key);
        defer std.testing.allocator.free(s);
        try std.testing.expectEqual(@as(usize, 8688), s.len);
        try std.testing.expect(try f.sig.verify(message, s, f.public_key));
    }
    // After the 32nd signature hash-sigs fills the private key with 0xFF, and
    // liboqs can no longer read either count from it.
    try std.testing.expectError(oqs.OqsError.InvalidKeySize, f.sig.sigsRemaining(f.secret_key));
    try std.testing.expectError(oqs.OqsError.InvalidKeySize, f.sig.sigsTotal(f.secret_key));
    // liboqs reports success here without writing a signature. The wrapper
    // turns that into KeyExhausted. An error union carries no slice, and
    // std.testing.allocator fails the test on any leaked signature buffer.
    try std.testing.expectError(oqs.OqsError.KeyExhausted, f.sig.sign(message, &f.secret_key));
    try std.testing.expectError(oqs.OqsError.KeyExhausted, f.sig.sign(message, &f.secret_key));
    try std.testing.expectError(oqs.OqsError.InvalidKeySize, f.sig.sigsRemaining(f.secret_key));
}

test "XMSS-SHA2_10_256 makes 1024 signatures, the 1024th at sigsRemaining 0 does not verify, sigsRemaining then wraps to 2^64 - 1, and the next sign fails with SignFailed, not KeyExhausted" {
    var f = try Fixture.init(xmss_h10.name);
    defer f.deinit();
    var i: u64 = 0;
    while (i < 1023) : (i += 1) {
        // Reads 1023, 1022, ..., 1 before each signature.
        try std.testing.expectEqual(1023 - i, try f.sig.sigsRemaining(f.secret_key));
        const s = try f.sig.sign(message, &f.secret_key);
        defer std.testing.allocator.free(s);
        try std.testing.expect(try f.sig.verify(message, s, f.public_key));
    }
    try std.testing.expectEqual(@as(u64, 0), try f.sig.sigsRemaining(f.secret_key));
    try std.testing.expectEqual(@as(u64, 1023), try f.sig.sigsTotal(f.secret_key));

    // At the last index liboqs wipes the key and signs with the zeroed seeds.
    // Checked against liboqs 0.16.0: that signature has the full length and
    // does not verify under the public key.
    const last = try f.sig.sign(message, &f.secret_key);
    defer std.testing.allocator.free(last);
    try std.testing.expectEqual(@as(usize, 2500), last.len);
    try std.testing.expect(!try f.sig.verify(message, last, f.public_key));

    // liboqs computes the last index minus the index, 1023 - 1024, in unsigned
    // 64-bit arithmetic, so the count wraps.
    try std.testing.expectEqual(@as(u64, 18446744073709551615), try f.sig.sigsRemaining(f.secret_key));
    try std.testing.expectEqual(@as(u64, 1023), try f.sig.sigsTotal(f.secret_key));

    // XMSS reports an error status here, unlike LMS, so it stays SignFailed.
    try std.testing.expectError(oqs.OqsError.SignFailed, f.sig.sign(message, &f.secret_key));
}

test "verify rejects a tampered message, a flipped signature byte, another key pair's public key and a truncated or extended signature" {
    for (exercised) |e| {
        var f = try Fixture.init(e.name);
        defer f.deinit();
        var other = try Fixture.init(e.name);
        defer other.deinit();

        const s = try f.sig.sign(message, &f.secret_key);
        defer std.testing.allocator.free(s);
        try std.testing.expect(try f.sig.verify(message, s, f.public_key));

        try std.testing.expect(!try f.sig.verify("the quick brown fax", s, f.public_key));

        const flipped = try std.testing.allocator.dupe(u8, s);
        defer std.testing.allocator.free(flipped);
        flipped[flipped.len / 2] ^= 0x01;
        try std.testing.expect(!try f.sig.verify(message, flipped, f.public_key));

        try std.testing.expect(!try f.sig.verify(message, s, other.public_key));

        // liboqs checks the exact signature length for every stateful variant.
        try std.testing.expect(!try f.sig.verify(message, s[0 .. s.len - 1], f.public_key));
        try std.testing.expect(!try f.sig.verify(message, s[0..0], f.public_key));

        const longer = try std.testing.allocator.alloc(u8, s.len + 1);
        defer std.testing.allocator.free(longer);
        @memcpy(longer[0..s.len], s);
        longer[s.len] = 0;
        try std.testing.expect(!try f.sig.verify(message, longer, f.public_key));
    }
}

// A signature of exactly `len` bytes in its own allocation, filled with `byte`.
// An allocation of length 0 has the dangling pointer of an empty Zig slice.
fn exactSignature(len: usize, byte: u8) ![]u8 {
    const bytes = try std.testing.allocator.alloc(u8, len);
    @memset(bytes, byte);
    return bytes;
}

test "verify returns false for an empty, short, long or cut signature, each in its own exact allocation, and still accepts a valid one" {
    // The liboqs stateful verify reads the signature before it checks the
    // length for some variants. std.testing.allocator catches a leak or a
    // double free of the exact allocations. It cannot see a read past the end
    // of one unless the pointer faults, and the AddressSanitizer is not
    // available in this build. The empty signature faulting without the fix,
    // and these passing, is the evidence.
    for ([_]Expected{ xmss_h10, lms_h5_w8 }) |e| {
        var f = try Fixture.init(e.name);
        defer f.deinit();
        const max = e.signature;
        try std.testing.expectEqual(max, f.sig.lengthSignatureMax());

        const valid = try f.sig.sign(message, &f.secret_key);
        defer std.testing.allocator.free(valid);
        try std.testing.expectEqual(max, valid.len);

        for ([_]usize{ 0, 1, max / 2, max - 1, max + 1, 2 * max }) |len| {
            for ([_]u8{ 0x00, 0xFF, 0xA5 }) |byte| {
                const hostile = try exactSignature(len, byte);
                defer std.testing.allocator.free(hostile);
                if (try f.sig.verify(message, hostile, f.public_key)) {
                    std.debug.print("{s}: a hostile signature of {d} bytes verified\n", .{ e.name, len });
                    return error.TestUnexpectedResult;
                }
            }
        }

        // A valid signature with its last byte just past the slice.
        const padded = try std.testing.allocator.alloc(u8, max);
        defer std.testing.allocator.free(padded);
        @memset(padded, 0);
        @memcpy(padded[0..valid.len], valid);
        try std.testing.expect(!try f.sig.verify(message, padded[0 .. max - 1], f.public_key));

        // A valid signature in its own allocation still verifies.
        const exact = try std.testing.allocator.dupe(u8, valid);
        defer std.testing.allocator.free(exact);
        try std.testing.expect(try f.sig.verify(message, exact, f.public_key));
        // A valid signature with one extra byte after it does not.
        const longer = try std.testing.allocator.alloc(u8, max + 1);
        defer std.testing.allocator.free(longer);
        @memcpy(longer[0..max], valid);
        longer[max] = 0;
        try std.testing.expect(!try f.sig.verify(message, longer, f.public_key));
    }
}

test "the typed stateful isValidSignature returns false for an empty, short and long signature and true for the valid one" {
    const T = oqs.sig_stfl.LmsSha256H5W8;
    var kp = try T.generateKeyPair(std.testing.allocator);
    defer kp.public_key.deinit();
    defer kp.secret_key.deinit();
    var signature = try kp.secret_key.sign(message);
    defer signature.deinit();
    const max = T.signature_max_length;
    try std.testing.expectEqual(@as(usize, 1296), max);
    for ([_]usize{ 0, 1, max - 1, max + 1 }) |len| {
        const hostile = try exactSignature(len, 0xA5);
        defer std.testing.allocator.free(hostile);
        try std.testing.expect(!try kp.public_key.isValidSignature(message, hostile));
    }
    try std.testing.expect(try kp.public_key.isValidSignature(message, signature.bytes));
}

test "init with an unknown name returns AlgorithmNotAvailable" {
    try std.testing.expectError(oqs.OqsError.AlgorithmNotAvailable, oqs.SigStfl.init(std.testing.allocator, "XMSS-NOT-A-VARIANT"));
    try std.testing.expectError(oqs.OqsError.AlgorithmNotAvailable, oqs.SigStfl.init(std.testing.allocator, "ML-DSA-65"));
}

test "verify with a wrong-length public key returns InvalidKeySize" {
    var f = try Fixture.init(lms_h5_w8.name);
    defer f.deinit();
    const s = try f.sig.sign(message, &f.secret_key);
    defer std.testing.allocator.free(s);
    try std.testing.expectError(oqs.OqsError.InvalidKeySize, f.sig.verify(message, s, f.public_key[0 .. f.public_key.len - 1]));
    try std.testing.expectError(oqs.OqsError.InvalidKeySize, f.sig.verify(message, s, &[_]u8{}));
}

test "a secret key state from another algorithm returns InvalidKeySize and is not advanced" {
    var lms = try Fixture.init(lms_h5_w8.name);
    defer lms.deinit();
    var lms_w4 = try oqs.SigStfl.init(std.testing.allocator, "LMS_SHA256_H5_W4");
    defer lms_w4.deinit();

    try std.testing.expectError(oqs.OqsError.InvalidKeySize, lms_w4.sign(message, &lms.secret_key));
    try std.testing.expectError(oqs.OqsError.InvalidKeySize, lms_w4.sigsRemaining(lms.secret_key));
    try std.testing.expectError(oqs.OqsError.InvalidKeySize, lms_w4.sigsTotal(lms.secret_key));
    try std.testing.expectEqual(@as(u64, 31), try lms.sig.sigsRemaining(lms.secret_key));
}

test "four signatures from one key carry the indices 0, 1, 2 and 3 in their own bytes" {
    for (exercised) |e| {
        var f = try Fixture.init(e.name);
        defer f.deinit();
        var expected: u64 = 0;
        while (expected < 4) : (expected += 1) {
            const s = try f.sig.sign(message, &f.secret_key);
            defer std.testing.allocator.free(s);
            try std.testing.expectEqual(expected, e.index(s));
            try std.testing.expect(try f.sig.verify(message, s, f.public_key));
        }
    }
}

// SigStflSecretKey holds a pointer to the liboqs key object, so copying the
// value copies the pointer and both copies share one state. The API has no
// way to make a second, independent state from a key.
test "a copied SigStflSecretKey shares one state, so signing through the copy and the original never reuses an index" {
    for (exercised) |e| {
        var f = try Fixture.init(e.name);
        defer f.deinit();
        // Only f.deinit releases the state, because the copy owns nothing.
        var copy = f.secret_key;

        const s1 = try f.sig.sign(message, &copy);
        defer std.testing.allocator.free(s1);
        const s2 = try f.sig.sign(message, &f.secret_key);
        defer std.testing.allocator.free(s2);
        const s3 = try f.sig.sign(message, &copy);
        defer std.testing.allocator.free(s3);

        try std.testing.expectEqual(@as(u64, 0), e.index(s1));
        try std.testing.expectEqual(@as(u64, 1), e.index(s2));
        try std.testing.expectEqual(@as(u64, 2), e.index(s3));
        try std.testing.expectEqual(e.sigs_total - 3, try f.sig.sigsRemaining(f.secret_key));
        try std.testing.expectEqual(e.sigs_total - 3, try f.sig.sigsRemaining(copy));
        try std.testing.expect(try f.sig.verify(message, s1, f.public_key));
        try std.testing.expect(try f.sig.verify(message, s2, f.public_key));
        try std.testing.expect(try f.sig.verify(message, s3, f.public_key));
    }
}

// The seed comes from build.zig (default 0x5717f022, override with
// -Dfuzz-seed=N). The test prints it at the start of a run and again in every
// failure message. `zig build test --summary all` also shows it in the name of
// this binary's run step.
test "fuzz with a seed from the build: several seeded valid pairs per family are accepted, and mutated or swapped ones are rejected" {
    const seed: u64 = build_options.fuzz_seed;
    std.debug.print("fuzz seed 0x{x}\n", .{seed});
    var prng = std.Random.DefaultPrng.init(seed);
    const rand = prng.random();
    const pairs = 4;
    const rounds = 12;
    const max_message = 128;

    for (exercised) |e| {
        var f = try Fixture.init(e.name);
        defer f.deinit();

        // Each pair gets its own message of a seeded length and its own
        // signature, at its own index.
        var messages: [pairs][max_message]u8 = undefined;
        var lengths: [pairs]usize = undefined;
        var signatures: [pairs][]u8 = undefined;
        var made: usize = 0;
        defer for (signatures[0..made]) |s| std.testing.allocator.free(s);
        while (made < pairs) : (made += 1) {
            lengths[made] = rand.intRangeAtMost(usize, 1, max_message);
            rand.bytes(messages[made][0..lengths[made]]);
            signatures[made] = try f.sig.sign(messages[made][0..lengths[made]], &f.secret_key);
        }

        const bad_sig = try std.testing.allocator.alloc(u8, e.signature);
        defer std.testing.allocator.free(bad_sig);
        var bad_msg: [max_message]u8 = undefined;

        for (0..pairs) |p| {
            const msg = messages[p][0..lengths[p]];
            const s = signatures[p];

            // False positives: a signature checked against another pair's
            // message must fail.
            for (0..pairs) |q| {
                const other = messages[q][0..lengths[q]];
                if (q == p or std.mem.eql(u8, other, msg)) continue;
                if (try f.sig.verify(other, s, f.public_key)) {
                    std.debug.print("{s}: accepted signature {d} for message {d} (seed 0x{x})\n", .{ e.name, p, q, seed });
                    return error.TestUnexpectedResult;
                }
            }

            var round: usize = 0;
            while (round < rounds) : (round += 1) {
                // False positives: one byte changed by a nonzero mask must fail.
                @memcpy(bad_sig, s);
                const sig_at = rand.uintLessThan(usize, s.len);
                bad_sig[sig_at] ^= rand.intRangeAtMost(u8, 1, 255);
                if (try f.sig.verify(msg, bad_sig, f.public_key)) {
                    std.debug.print("{s}: pair {d} accepted a signature mutated at byte {d} (seed 0x{x})\n", .{ e.name, p, sig_at, seed });
                    return error.TestUnexpectedResult;
                }

                @memcpy(bad_msg[0..msg.len], msg);
                const msg_at = rand.uintLessThan(usize, msg.len);
                bad_msg[msg_at] ^= rand.intRangeAtMost(u8, 1, 255);
                if (try f.sig.verify(bad_msg[0..msg.len], s, f.public_key)) {
                    std.debug.print("{s}: pair {d} accepted a message mutated at byte {d} (seed 0x{x})\n", .{ e.name, p, msg_at, seed });
                    return error.TestUnexpectedResult;
                }

                // False negatives: the untouched pair must still verify.
                if (!try f.sig.verify(msg, s, f.public_key)) {
                    std.debug.print("{s}: rejected valid pair {d} in round {d} (seed 0x{x})\n", .{ e.name, p, round, seed });
                    return error.TestUnexpectedResult;
                }
            }
        }
    }
}
