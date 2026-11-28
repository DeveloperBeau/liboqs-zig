//! Tests of the variation case checks, the same code the `variation` harness
//! runs. A sample of algorithms goes through the real checks for a few cases,
//! with fast ones and one of each slower family that once crashed or took long
//! in the harness (SLH-DSA, CROSS). The failure tests give the checks a wrapper
//! that misbehaves in one way and require the right step name in the report,
//! so the checks cannot pass by always saying yes or always saying no.
//!
//! The checks seed the process-global KAT generator, so these tests have their
//! own binary, like the fuzz tests.
const std = @import("std");
const oqs = @import("oqs");
const checks = @import("variation_checks");

const a = std.testing.allocator;
const KemOps = checks.VariationKemOperations;
const SigOps = checks.VariationSigOperations;
const seed: u64 = 0x0016_0000_4F51_5300;

// --- Success on a sample --------------------------------------------------------

test "sample KEMs pass the real case checks, ML-KEM-512 with its seeded forms and HQC-1 without" {
    var mismatch = checks.VariationMismatch.init("", 0, seed);
    inline for (.{ oqs.kem.MlKem512, oqs.kem.Hqc1 }) |T| {
        const ops = KemOps.forTyped(T);
        for (0..3) |case_number| try checks.checkKemCase(a, ops, seed, case_number, &mismatch);
    }
}

test "sample signature schemes pass the real case checks, with and without context support" {
    var mismatch = checks.VariationMismatch.init("", 0, seed);
    inline for (.{
        oqs.sig.MlDsa44,
        oqs.sig.Falcon512,
        oqs.sig.Mayo1,
        oqs.sig.SlhDsaPureSha2128f,
        oqs.sig.CrossRsdp128Small,
    }) |T| {
        const ops = SigOps.forTyped(T);
        for (0..2) |case_number| try checks.checkSigCase(a, ops, seed, case_number, &mismatch);
    }
}

test "a case repeats: the same run seed and case give the same result in any order" {
    var mismatch = checks.VariationMismatch.init("", 0, seed);
    const ops = SigOps.forTyped(oqs.sig.MlDsa44);
    try checks.checkSigCase(a, ops, seed, 5, &mismatch);
    try checks.checkSigCase(a, ops, seed, 1, &mismatch);
    try checks.checkSigCase(a, ops, seed, 5, &mismatch);
}

test "the hand-written support tables match what the sample needs" {
    try std.testing.expect(checks.hasSeededForms("ML-KEM-512"));
    try std.testing.expect(!checks.hasSeededForms("HQC-1"));
    try std.testing.expect(checks.takesContext("ML-DSA-44"));
    try std.testing.expect(checks.takesContext("SLH_DSA_PURE_SHA2_128F"));
    try std.testing.expect(!checks.takesContext("Falcon-512"));
    try std.testing.expect(!checks.takesContext("cross-rsdp-128-small"));
}

// --- Failure seams: signatures ------------------------------------------------

const real_sig = SigOps.forTyped(oqs.sig.MlDsa44);
const real_falcon = SigOps.forTyped(oqs.sig.Falcon512);

fn expectSigStep(ops: SigOps, step: []const u8) !void {
    var mismatch = checks.VariationMismatch.init("", 0, seed);
    try std.testing.expectError(error.VariationMismatch, checks.checkSigCase(a, ops, seed, 0, &mismatch));
    try std.testing.expectEqualStrings(step, mismatch.step);
}

fn alwaysAccepts(_: std.mem.Allocator, _: []const u8, _: []const u8, _: []const u8) oqs.OqsError!bool {
    return true;
}

fn alwaysAcceptsWithContext(_: std.mem.Allocator, _: []const u8, _: []const u8, _: []const u8, _: []const u8) oqs.OqsError!bool {
    return true;
}

fn neverAccepts(_: std.mem.Allocator, _: []const u8, _: []const u8, _: []const u8) oqs.OqsError!bool {
    return false;
}

fn neverAcceptsWithContext(_: std.mem.Allocator, _: []const u8, _: []const u8, _: []const u8, _: []const u8) oqs.OqsError!bool {
    return false;
}

fn acceptsEmpty(allocator: std.mem.Allocator, message: []const u8, signature: []const u8, public_key: []const u8) oqs.OqsError!bool {
    if (signature.len == 0) return true;
    return real_falcon.verify(allocator, message, signature, public_key);
}

fn acceptsEmptyWithContext(allocator: std.mem.Allocator, message: []const u8, signature: []const u8, context: []const u8, public_key: []const u8) oqs.OqsError!bool {
    if (signature.len == 0) return true;
    return real_falcon.verifyWithContext(allocator, message, signature, context, public_key);
}

fn flippedSignature(allocator: std.mem.Allocator, message: []const u8, secret_key: []const u8) oqs.OqsError![]u8 {
    const signature = try real_sig.sign(allocator, message, secret_key);
    signature[0] ^= 1;
    return signature;
}

fn flippedPublicKey() oqs.OqsError!SigOps.KeyPair {
    return error.InvalidKeySize;
}

fn importAnything(_: std.mem.Allocator, _: []const u8) oqs.OqsError!void {}

fn signsUnderLongContext(allocator: std.mem.Allocator, message: []const u8, _: []const u8, secret_key: []const u8) oqs.OqsError![]u8 {
    return real_sig.sign(allocator, message, secret_key);
}

test "a wrapper that accepts every signature is reported at the first changed signature of ML-DSA" {
    var ops = real_sig;
    ops.verify = alwaysAccepts;
    ops.verifyWithContext = alwaysAcceptsWithContext;
    try expectSigStep(ops, "verification of a changed signature");
}

test "a wrapper that accepts every signature is reported at the changed signature for a scheme without strong unforgeability, because C says no" {
    var ops = real_falcon;
    ops.verify = alwaysAccepts;
    ops.verifyWithContext = alwaysAcceptsWithContext;
    try expectSigStep(ops, "verification of a changed signature");
}

test "a wrapper that rejects every signature is reported at the valid signature of C" {
    var ops = real_sig;
    ops.verify = neverAccepts;
    ops.verifyWithContext = neverAcceptsWithContext;
    try expectSigStep(ops, "wrapper verification of the C signature");
}

test "a wrapper that accepts only an empty signature is reported at the empty signature step" {
    var ops = real_falcon;
    ops.verify = acceptsEmpty;
    ops.verifyWithContext = acceptsEmptyWithContext;
    try expectSigStep(ops, "verification of an empty signature");
}

test "a wrapper that signs differently from C is reported at the signature step" {
    var ops = real_sig;
    ops.sign = flippedSignature;
    ops.signWithContext = struct {
        fn call(allocator: std.mem.Allocator, message: []const u8, context: []const u8, secret_key: []const u8) oqs.OqsError![]u8 {
            const signature = try real_sig.signWithContext(allocator, message, context, secret_key);
            signature[0] ^= 1;
            return signature;
        }
    }.call;
    try expectSigStep(ops, "signature");
}

test "a wrapper that cannot make a key pair is reported at the key pair step" {
    var ops = real_sig;
    ops.generateKeyPair = struct {
        fn call(_: std.mem.Allocator) oqs.OqsError!SigOps.KeyPair {
            return flippedPublicKey();
        }
    }.call;
    try expectSigStep(ops, "key pair");
}

test "a wrapper that imports a key of any length is reported at the import step" {
    var ops = real_sig;
    ops.importPublicKey = importAnything;
    try expectSigStep(ops, "import of a key of the wrong length");
}

test "a wrapper that signs under a context over 255 bytes is reported at that step" {
    var ops = real_sig;
    ops.signWithContext = struct {
        fn call(allocator: std.mem.Allocator, message: []const u8, context: []const u8, secret_key: []const u8) oqs.OqsError![]u8 {
            if (context.len > 255) return signsUnderLongContext(allocator, message, context, secret_key);
            return real_sig.signWithContext(allocator, message, context, secret_key);
        }
    }.call;
    try expectSigStep(ops, "signing under a context over 255 bytes");
}

// --- Failure seams: KEMs ------------------------------------------------------

const real_kem = KemOps.forTyped(oqs.kem.MlKem512);

fn expectKemStep(ops: KemOps, step: []const u8) !void {
    var mismatch = checks.VariationMismatch.init("", 0, seed);
    try std.testing.expectError(error.VariationMismatch, checks.checkKemCase(a, ops, seed, 0, &mismatch));
    try std.testing.expectEqualStrings(step, mismatch.step);
}

test "a wrapper that decapsulates to the wrong secret is reported at the decapsulation of the C ciphertext" {
    var ops = real_kem;
    ops.decapsulate = struct {
        fn call(allocator: std.mem.Allocator, ciphertext: []const u8, secret_key: []const u8) oqs.OqsError![]u8 {
            const secret = try real_kem.decapsulate(allocator, ciphertext, secret_key);
            secret[0] ^= 1;
            return secret;
        }
    }.call;
    try expectKemStep(ops, "wrapper decapsulation of the C ciphertext");
}

test "a wrapper that encapsulates a different secret is reported at the shared secret step" {
    var ops = real_kem;
    ops.encapsulate = struct {
        fn call(allocator: std.mem.Allocator, public_key: []const u8) oqs.OqsError!KemOps.Encapsulation {
            const enc = try real_kem.encapsulate(allocator, public_key);
            enc.shared_secret[0] ^= 1;
            return enc;
        }
    }.call;
    try expectKemStep(ops, "shared secret");
}

test "a wrapper that accepts a ciphertext of the wrong length is reported at the short ciphertext step" {
    var ops = real_kem;
    ops.decapsulate = struct {
        fn call(allocator: std.mem.Allocator, ciphertext: []const u8, secret_key: []const u8) oqs.OqsError![]u8 {
            if (ciphertext.len != 768) return allocator.alloc(u8, 32);
            return real_kem.decapsulate(allocator, ciphertext, secret_key);
        }
    }.call;
    try expectKemStep(ops, "decapsulation of a short ciphertext");
}

test "a wrapper that fails on an all-zero ciphertext where C does not is reported at that step" {
    var ops = real_kem;
    ops.decapsulate = struct {
        fn call(allocator: std.mem.Allocator, ciphertext: []const u8, secret_key: []const u8) oqs.OqsError![]u8 {
            if (ciphertext.len == 768 and std.mem.allEqual(u8, ciphertext, 0)) return error.DecapsulationFailed;
            return real_kem.decapsulate(allocator, ciphertext, secret_key);
        }
    }.call;
    try expectKemStep(ops, "decapsulation of an all-zero ciphertext");
}

var decapsulation_calls: usize = 0;

test "a wrapper that fails only on the changed ciphertext is reported at the changed ciphertext step" {
    // The second decapsulation of a case is the one of the changed ciphertext, after
    // the decapsulation of the ciphertext of C.
    decapsulation_calls = 0;
    var ops = real_kem;
    ops.decapsulate = struct {
        fn call(allocator: std.mem.Allocator, ciphertext: []const u8, secret_key: []const u8) oqs.OqsError![]u8 {
            decapsulation_calls += 1;
            if (decapsulation_calls == 2) return error.DecapsulationFailed;
            return real_kem.decapsulate(allocator, ciphertext, secret_key);
        }
    }.call;
    try expectKemStep(ops, "decapsulation of a changed ciphertext");
}

test "a wrapper that has seeded key generation for a KEM without seeds is reported" {
    var ops = KemOps.forTyped(oqs.kem.Hqc1);
    ops.generateKeyPairFromSeed = struct {
        fn call(allocator: std.mem.Allocator, _: []const u8) oqs.OqsError!KemOps.KeyPair {
            return KemOps.forTyped(oqs.kem.Hqc1).generateKeyPair(allocator);
        }
    }.call;
    try expectKemStep(ops, "key pair from a seed");
}

// --- The report line ----------------------------------------------------------

test "the report names the algorithm, case, seed and step, and the command that repeats the case" {
    var ops = real_sig;
    ops.verify = neverAccepts;
    ops.verifyWithContext = neverAcceptsWithContext;
    var mismatch = checks.VariationMismatch.init("", 0, 0x1234);
    try std.testing.expectError(error.VariationMismatch, checks.checkSigCase(a, ops, 0x1234, 4, &mismatch));
    var buffer: [1024]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try mismatch.write(&writer);
    const line = writer.buffered();
    try std.testing.expect(std.mem.startsWith(u8, line, "VARIATION MISMATCH ML-DSA-44 case 4 seed 0x1234 step wrapper verification of the C signature: "));
    try std.testing.expect(std.mem.indexOf(u8, line, "OQS_VARIATION_ONLY=ML-DSA-44 OQS_VARIATION_CASES=5 OQS_VARIATION_SEED=0x1234") != null);
}
