//! Fuzz tests of the variation case checks. The run seeds and the case
//! numbers come from a generator seeded by the build (default 0x5717f022,
//! override with -Dfuzz-seed=N), and the seed is printed first. Both
//! directions are checked over every random seed. False negatives: a correct
//! wrapper passes the case, so valid input is always accepted and nothing
//! hostile makes a correct wrapper fail. False positives: a wrapper that
//! accepts every signature, one that rejects every one and a KEM that accepts
//! a ciphertext of the wrong length are each caught at every random seed.
//!
//! The checks seed the process-global KAT generator, so these tests have their
//! own binary. The rounds are few so a Debug run stays quick.
const std = @import("std");
const oqs = @import("oqs");
const checks = @import("variation_checks");
const build_options = @import("build_options");

const a = std.testing.allocator;
const KemOps = checks.VariationKemOperations;
const SigOps = checks.VariationSigOperations;
const rounds = 3;

fn start(salt: u64) std.Random.DefaultPrng {
    const fuzz_seed: u64 = build_options.fuzz_seed;
    std.debug.print("fuzz seed 0x{x}\n", .{fuzz_seed});
    return std.Random.DefaultPrng.init(fuzz_seed ^ salt);
}

test "fuzz: a correct wrapper passes every random case, KEMs and signatures" {
    var prng = start(0x41);
    const random = prng.random();
    for (0..rounds) |_| {
        const run_seed = random.int(u64);
        const case_number = random.uintLessThan(u64, 1000);
        var mismatch = checks.VariationMismatch.init("", 0, run_seed);
        inline for (.{ oqs.kem.MlKem512, oqs.kem.Hqc1 }) |T|
            try checks.checkKemCase(a, KemOps.forTyped(T), run_seed, case_number, &mismatch);
        inline for (.{ oqs.sig.MlDsa44, oqs.sig.Falcon512, oqs.sig.Mayo1 }) |T|
            try checks.checkSigCase(a, SigOps.forTyped(T), run_seed, case_number, &mismatch);
    }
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

test "fuzz: a wrapper that accepts every signature or none is caught at every random seed" {
    var prng = start(0x42);
    const random = prng.random();
    inline for (.{ oqs.sig.MlDsa44, oqs.sig.Falcon512 }) |T| {
        const real = SigOps.forTyped(T);
        var accepts = real;
        accepts.verify = alwaysAccepts;
        accepts.verifyWithContext = alwaysAcceptsWithContext;
        var rejects = real;
        rejects.verify = neverAccepts;
        rejects.verifyWithContext = neverAcceptsWithContext;
        for (0..rounds) |_| {
            const run_seed = random.int(u64);
            const case_number = random.uintLessThan(u64, 1000);
            var mismatch = checks.VariationMismatch.init("", 0, run_seed);
            try std.testing.expectError(error.VariationMismatch, checks.checkSigCase(a, accepts, run_seed, case_number, &mismatch));
            try std.testing.expectEqual(run_seed, mismatch.seed);
            try std.testing.expectError(error.VariationMismatch, checks.checkSigCase(a, rejects, run_seed, case_number, &mismatch));
            try std.testing.expectEqualStrings("wrapper verification of the C signature", mismatch.step);
        }
    }
}

test "fuzz: a KEM that accepts a short ciphertext is caught at every random seed" {
    var prng = start(0x43);
    const random = prng.random();
    const real = KemOps.forTyped(oqs.kem.MlKem512);
    var lax = real;
    lax.decapsulate = struct {
        fn call(allocator: std.mem.Allocator, ciphertext: []const u8, secret_key: []const u8) oqs.OqsError![]u8 {
            if (ciphertext.len != 768) return allocator.alloc(u8, 32);
            return KemOps.forTyped(oqs.kem.MlKem512).decapsulate(allocator, ciphertext, secret_key);
        }
    }.call;
    for (0..rounds) |_| {
        const run_seed = random.int(u64);
        var mismatch = checks.VariationMismatch.init("", 0, run_seed);
        try std.testing.expectError(error.VariationMismatch, checks.checkKemCase(a, lax, run_seed, random.uintLessThan(u64, 1000), &mismatch));
        try std.testing.expectEqualStrings("decapsulation of a short ciphertext", mismatch.step);
    }
}
