//! One seeded variation case of one KEM, with the hostile inputs of the wrapper.
//!
//! The case follows the liboqs-rust parity tool, so the ports agree on what a
//! variation is. The raw C library is the oracle, called through `c_api`, and
//! the Zig wrapper is what is checked. Each side gets the same KAT entropy
//! before its call, so the key pair, the encapsulation and the seeded forms
//! must match byte for byte.
//!
//! The hostile inputs come after, on the objects the case already made. C
//! cannot be called with a buffer of the wrong length without reading out of
//! bounds, so for a wrong length the expected error is written here by hand
//! and the wrapper must return exactly that one.
const std = @import("std");
const oqs = @import("oqs");
const c = @import("c_api");
const VariationGenerator = @import("variation_generator.zig").VariationGenerator;
const VariationMismatch = @import("variation_mismatch.zig").VariationMismatch;
const VariationKemOperations = @import("variation_kem_operations.zig").VariationKemOperations;
const compare = @import("variation_compare.zig");

/// What a case returns: a recorded mismatch, or no memory.
pub const CaseError = compare.Failure || std.mem.Allocator.Error;

// Hand-written from the liboqs 0.16.0 sources: only ML-KEM has seeded key
// generation and encapsulation. The seed lengths are 64 and 32 bytes.
const seeded_names = [_][]const u8{ "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };
const key_pair_seed_length = 64;
const encapsulation_seed_length = 32;

/// True for the mechanisms that liboqs 0.16.0 gives a seeded form, as written out by hand.
pub fn hasSeededForms(name: []const u8) bool {
    for (seeded_names) |seeded| {
        if (std.mem.eql(u8, name, seeded)) return true;
    }
    return false;
}

const step_key_pair = "key pair";
const step_public_key = "public key";
const step_secret_key = "secret key";
const step_encapsulation = "encapsulation";
const step_ciphertext = "ciphertext";
const step_shared_secret = "shared secret";
const step_c_decaps = "C decapsulation of the wrapper ciphertext";
const step_wrapper_decaps = "wrapper decapsulation of the C ciphertext";
const step_changed = "decapsulation of a changed ciphertext";
const step_short = "decapsulation of a short ciphertext";
const step_seed_support = "seeded forms of the algorithm";
const step_seeded_pair = "key pair from a seed";
const step_seeded_public_key = "public key from a seed";
const step_seeded_secret_key = "secret key from a seed";
const step_seeded_encapsulation = "encapsulation from a seed";
const step_seeded_ciphertext = "ciphertext from a seed";
const step_seeded_secret = "shared secret from a seed";
const step_seeded_round_trip = "decapsulation of a ciphertext from a seed";
const step_long = "decapsulation of a long ciphertext";
const step_empty = "decapsulation of an empty ciphertext";
const step_zero = "decapsulation of an all-zero ciphertext";
const step_ones = "decapsulation of an all-ones ciphertext";
const step_public_key_length = "encapsulation to a public key of the wrong length";
const step_seeded_public_key_length = "seeded encapsulation to a public key of the wrong length";
const step_secret_key_length = "decapsulation with a secret key of the wrong length";
const step_typed_key_length = "import of a key of the wrong length";
const step_seed_length = "seed of the wrong length";

fn describe(ok: bool) []const u8 {
    return if (ok) "succeeds" else "fails";
}

// The decapsulation of the raw C library. Null when C fails.
fn cDecaps(allocator: std.mem.Allocator, kem: *const c.OQS_KEM, ciphertext: []const u8, secret_key: []const u8) std.mem.Allocator.Error!?[]u8 {
    const secret = try allocator.alloc(u8, kem.length_shared_secret);
    if (c.OQS_KEM_decaps(kem, secret.ptr, ciphertext.ptr, secret_key.ptr) != c.OQS_SUCCESS) {
        compare.wipeFree(allocator, secret);
        return null;
    }
    return secret;
}

/// Runs case `case_number` of the KEM that `ops` wraps, under the run seed
/// `run_seed`. A failed expectation is recorded in `mismatch` and returned as
/// `error.VariationMismatch`. The detail of a mismatch holds no secret bytes.
pub fn checkKemCase(allocator: std.mem.Allocator, ops: VariationKemOperations, run_seed: u64, case_number: u64, mismatch: *VariationMismatch) CaseError!void {
    const name = ops.algorithm_name;
    mismatch.* = VariationMismatch.init(name, case_number, run_seed);
    var generator = VariationGenerator.forCase(run_seed, name, case_number);
    const key_entropy = generator.entropy();
    const encapsulation_entropy = generator.entropy();

    const kem = c.OQS_KEM_new(name.ptr) orelse return mismatch.fail("algorithm", "C does not know the algorithm", .{});
    defer c.OQS_KEM_free(kem);
    const length_public_key: usize = kem.*.length_public_key;
    const length_secret_key: usize = kem.*.length_secret_key;
    const length_ciphertext: usize = kem.*.length_ciphertext;
    const length_shared_secret: usize = kem.*.length_shared_secret;
    const length_key_seed: usize = kem.*.length_keypair_seed;
    const length_encapsulation_seed: usize = kem.*.length_encaps_seed;

    // The key pair from entropy. Both sides must succeed, so a case cannot pass by both saying no.
    const c_public_key = try allocator.alloc(u8, length_public_key);
    defer allocator.free(c_public_key);
    const c_secret_key = try allocator.alloc(u8, length_secret_key);
    defer compare.wipeFree(allocator, c_secret_key);
    oqs.testing.seedKat(&key_entropy);
    const c_key_pair_ok = c.OQS_KEM_keypair(kem, c_public_key.ptr, c_secret_key.ptr) == c.OQS_SUCCESS;
    oqs.testing.seedKat(&key_entropy);
    const wrapper_pair = ops.generateKeyPair(allocator) catch |err|
        return mismatch.fail(step_key_pair, "C {s}, the wrapper fails with {s}", .{ describe(c_key_pair_ok), @errorName(err) });
    defer allocator.free(wrapper_pair.public_key);
    defer compare.wipeFree(allocator, wrapper_pair.secret_key);
    if (!c_key_pair_ok) return mismatch.fail(step_key_pair, "C fails and the wrapper succeeds", .{});
    try compare.requireSameBytes(mismatch, step_public_key, c_public_key, wrapper_pair.public_key);
    try compare.requireSameBytes(mismatch, step_secret_key, c_secret_key, wrapper_pair.secret_key);

    // The encapsulation from entropy.
    const c_ciphertext = try allocator.alloc(u8, length_ciphertext);
    defer allocator.free(c_ciphertext);
    const c_secret = try allocator.alloc(u8, length_shared_secret);
    defer compare.wipeFree(allocator, c_secret);
    oqs.testing.seedKat(&encapsulation_entropy);
    const c_encaps_ok = c.OQS_KEM_encaps(kem, c_ciphertext.ptr, c_secret.ptr, c_public_key.ptr) == c.OQS_SUCCESS;
    oqs.testing.seedKat(&encapsulation_entropy);
    const wrapper_encaps = ops.encapsulate(allocator, wrapper_pair.public_key) catch |err|
        return mismatch.fail(step_encapsulation, "C {s}, the wrapper fails with {s}", .{ describe(c_encaps_ok), @errorName(err) });
    defer allocator.free(wrapper_encaps.ciphertext);
    defer compare.wipeFree(allocator, wrapper_encaps.shared_secret);
    if (!c_encaps_ok) return mismatch.fail(step_encapsulation, "C fails and the wrapper succeeds", .{});
    try compare.requireSameBytes(mismatch, step_ciphertext, c_ciphertext, wrapper_encaps.ciphertext);
    try compare.requireSameBytes(mismatch, step_shared_secret, c_secret, wrapper_encaps.shared_secret);

    // Each side decapsulates the ciphertext of the other side with the key of the other side.
    // Both must give the encapsulated secret, so the real ciphertext round-trips on both sides.
    const c_recovered = (try cDecaps(allocator, kem, wrapper_encaps.ciphertext, wrapper_pair.secret_key)) orelse
        return mismatch.fail(step_c_decaps, "C refuses the ciphertext", .{});
    defer compare.wipeFree(allocator, c_recovered);
    try compare.requireSameBytes(mismatch, step_c_decaps, wrapper_encaps.shared_secret, c_recovered);
    const wrapper_recovered = ops.decapsulate(allocator, c_ciphertext, c_secret_key) catch |err|
        return mismatch.fail(step_wrapper_decaps, "the wrapper fails with {s}", .{@errorName(err)});
    defer compare.wipeFree(allocator, wrapper_recovered);
    try compare.requireSameBytes(mismatch, step_wrapper_decaps, c_secret, wrapper_recovered);

    // A ciphertext with one bit changed: the same implicit-rejection secret or the same failure,
    // and never the encapsulated secret.
    const changed = try generator.withChangedBit(allocator, c_ciphertext);
    defer allocator.free(changed);
    try checkDecapsulationAgrees(allocator, mismatch, ops, kem, step_changed, changed, c_secret_key, c_secret);

    // A ciphertext one byte short is refused by the wrapper. C is not called with it.
    const short_ciphertext = try compare.resized(allocator, c_ciphertext, -1);
    defer allocator.free(short_ciphertext);
    try compare.requireRefusal(allocator, mismatch, step_short, error.InvalidKeySize, ops.decapsulate(allocator, short_ciphertext, c_secret_key));

    // The seeded forms. Only ML-KEM has them, and the others must refuse on both sides.
    const expects_seeds = hasSeededForms(name);
    if ((length_key_seed > 0) != expects_seeds or (length_encapsulation_seed > 0) != expects_seeds)
        return mismatch.fail(step_seed_support, "C reports seed lengths {d} and {d}, expected seeded forms: {s}", .{ length_key_seed, length_encapsulation_seed, if (expects_seeds) "yes" else "no" });
    if (expects_seeds and (length_key_seed != key_pair_seed_length or length_encapsulation_seed != encapsulation_seed_length))
        return mismatch.fail(step_seed_support, "C reports seed lengths {d} and {d}, expected {d} and {d}", .{ length_key_seed, length_encapsulation_seed, key_pair_seed_length, encapsulation_seed_length });

    const key_seed = try generator.bytes(allocator, @max(length_key_seed, 1));
    defer compare.wipeFree(allocator, key_seed);
    try checkSeededKeyPair(allocator, mismatch, ops, kem, expects_seeds, key_seed);

    const encapsulation_seed = try generator.bytes(allocator, @max(length_encapsulation_seed, 1));
    defer compare.wipeFree(allocator, encapsulation_seed);
    try checkSeededEncapsulation(allocator, mismatch, ops, kem, expects_seeds, c_public_key, c_secret_key, encapsulation_seed);

    try checkHostile(allocator, mismatch, ops, kem, expects_seeds, c_public_key, c_secret_key, c_ciphertext, c_secret, key_seed, encapsulation_seed);
}

// Decapsulates `ciphertext` on both sides. The results agree, and a secret is never `real_secret`.
fn checkDecapsulationAgrees(allocator: std.mem.Allocator, mismatch: *VariationMismatch, ops: VariationKemOperations, kem: *const c.OQS_KEM, step: []const u8, ciphertext: []const u8, secret_key: []const u8, real_secret: []const u8) CaseError!void {
    const c_result = try cDecaps(allocator, kem, ciphertext, secret_key);
    defer if (c_result) |secret| compare.wipeFree(allocator, secret);
    const wrapper_result = ops.decapsulate(allocator, ciphertext, secret_key);
    defer if (wrapper_result) |secret| compare.wipeFree(allocator, secret) else |_| {};
    try compare.requireAgreement(mismatch, step, c_result, wrapper_result);
    if (wrapper_result) |secret| {
        if (std.mem.eql(u8, secret, real_secret)) return mismatch.fail(step, "the secret is the encapsulated one", .{});
    } else |_| {}
}

fn checkSeededKeyPair(allocator: std.mem.Allocator, mismatch: *VariationMismatch, ops: VariationKemOperations, kem: *const c.OQS_KEM, expects_seeds: bool, key_seed: []const u8) CaseError!void {
    const c_public_key = try allocator.alloc(u8, kem.length_public_key);
    defer allocator.free(c_public_key);
    const c_secret_key = try allocator.alloc(u8, kem.length_secret_key);
    defer compare.wipeFree(allocator, c_secret_key);
    const c_ok = c.OQS_KEM_keypair_derand(kem, c_public_key.ptr, c_secret_key.ptr, key_seed.ptr) == c.OQS_SUCCESS;
    const wrapper_pair = ops.generateKeyPairFromSeed(allocator, key_seed);
    defer if (wrapper_pair) |pair| {
        allocator.free(pair.public_key);
        compare.wipeFree(allocator, pair.secret_key);
    } else |_| {};
    if (!expects_seeds) {
        if (c_ok) return mismatch.fail(step_seeded_pair, "C makes a key pair from a seed, none is expected", .{});
        return requireNotSupported(mismatch, step_seeded_pair, wrapper_pair);
    }
    const pair = wrapper_pair catch |err| return mismatch.fail(step_seeded_pair, "C {s}, the wrapper fails with {s}", .{ describe(c_ok), @errorName(err) });
    if (!c_ok) return mismatch.fail(step_seeded_pair, "C fails and the wrapper succeeds", .{});
    try compare.requireSameBytes(mismatch, step_seeded_public_key, c_public_key, pair.public_key);
    try compare.requireSameBytes(mismatch, step_seeded_secret_key, c_secret_key, pair.secret_key);
}

fn checkSeededEncapsulation(allocator: std.mem.Allocator, mismatch: *VariationMismatch, ops: VariationKemOperations, kem: *const c.OQS_KEM, expects_seeds: bool, public_key: []const u8, secret_key: []const u8, seed: []const u8) CaseError!void {
    const c_ciphertext = try allocator.alloc(u8, kem.length_ciphertext);
    defer allocator.free(c_ciphertext);
    const c_secret = try allocator.alloc(u8, kem.length_shared_secret);
    defer compare.wipeFree(allocator, c_secret);
    const c_ok = c.OQS_KEM_encaps_derand(kem, c_ciphertext.ptr, c_secret.ptr, public_key.ptr, seed.ptr) == c.OQS_SUCCESS;
    const wrapper_result = ops.encapsulateWithSeed(allocator, public_key, seed);
    defer if (wrapper_result) |enc| {
        allocator.free(enc.ciphertext);
        compare.wipeFree(allocator, enc.shared_secret);
    } else |_| {};
    if (!expects_seeds) {
        if (c_ok) return mismatch.fail(step_seeded_encapsulation, "C encapsulates from a seed, none is expected", .{});
        return requireNotSupported(mismatch, step_seeded_encapsulation, wrapper_result);
    }
    const enc = wrapper_result catch |err| return mismatch.fail(step_seeded_encapsulation, "C {s}, the wrapper fails with {s}", .{ describe(c_ok), @errorName(err) });
    if (!c_ok) return mismatch.fail(step_seeded_encapsulation, "C fails and the wrapper succeeds", .{});
    try compare.requireSameBytes(mismatch, step_seeded_ciphertext, c_ciphertext, enc.ciphertext);
    try compare.requireSameBytes(mismatch, step_seeded_secret, c_secret, enc.shared_secret);
    // The seeded ciphertext round-trips under the key of the case.
    const recovered = ops.decapsulate(allocator, enc.ciphertext, secret_key) catch |err|
        return mismatch.fail(step_seeded_round_trip, "the wrapper fails with {s}", .{@errorName(err)});
    defer compare.wipeFree(allocator, recovered);
    try compare.requireSameBytes(mismatch, step_seeded_round_trip, enc.shared_secret, recovered);
}

fn requireNotSupported(mismatch: *VariationMismatch, step: []const u8, result: anytype) CaseError!void {
    if (result) |_| {
        return mismatch.fail(step, "the wrapper makes a result, expected SeedNotSupported", .{});
    } else |err| {
        if (err != error.SeedNotSupported) return mismatch.fail(step, "the wrapper returned {s}, expected SeedNotSupported", .{@errorName(err)});
    }
}

fn checkHostile(
    allocator: std.mem.Allocator,
    mismatch: *VariationMismatch,
    ops: VariationKemOperations,
    kem: *const c.OQS_KEM,
    expects_seeds: bool,
    public_key: []const u8,
    secret_key: []const u8,
    ciphertext: []const u8,
    real_secret: []const u8,
    key_seed: []const u8,
    encapsulation_seed: []const u8,
) CaseError!void {
    // A ciphertext one byte long, and an empty one.
    const long_ciphertext = try compare.resized(allocator, ciphertext, 1);
    defer allocator.free(long_ciphertext);
    try compare.requireRefusal(allocator, mismatch, step_long, error.InvalidKeySize, ops.decapsulate(allocator, long_ciphertext, secret_key));
    try compare.requireRefusal(allocator, mismatch, step_empty, error.InvalidKeySize, ops.decapsulate(allocator, &.{}, secret_key));

    // An all-zero and an all-ones ciphertext of the right length. The two sides agree and
    // neither gives the encapsulated secret.
    const filled = try allocator.alloc(u8, ciphertext.len);
    defer allocator.free(filled);
    @memset(filled, 0x00);
    try checkDecapsulationAgrees(allocator, mismatch, ops, kem, step_zero, filled, secret_key, real_secret);
    @memset(filled, 0xFF);
    try checkDecapsulationAgrees(allocator, mismatch, ops, kem, step_ones, filled, secret_key, real_secret);

    // A public key one byte short or long, to encaps and to seeded encaps. The seeded form
    // checks the seed support before the key length, so an algorithm without seeds gives
    // SeedNotSupported.
    const wrong_seeded_key_error: oqs.OqsError = if (expects_seeds) error.InvalidKeySize else error.SeedNotSupported;
    const deltas = [_]isize{ -1, 1 };
    for (deltas) |delta| {
        const wrong_key = try compare.resized(allocator, public_key, delta);
        defer allocator.free(wrong_key);
        try compare.requireRefusal(allocator, mismatch, step_public_key_length, error.InvalidKeySize, ops.coreEncapsulate(allocator, wrong_key));
        try compare.requireRefusal(allocator, mismatch, step_seeded_public_key_length, wrong_seeded_key_error, ops.coreEncapsulateWithSeed(allocator, wrong_key, encapsulation_seed));
        try compare.requireRefusal(allocator, mismatch, step_typed_key_length, error.InvalidKeySize, ops.importPublicKey(allocator, wrong_key));

        // A secret key one byte short or long, to decaps.
        const wrong_secret_key = try compare.resized(allocator, secret_key, delta);
        defer compare.wipeFree(allocator, wrong_secret_key);
        try compare.requireRefusal(allocator, mismatch, step_secret_key_length, error.InvalidKeySize, ops.coreDecapsulate(allocator, ciphertext, wrong_secret_key));
        try compare.requireRefusal(allocator, mismatch, step_secret_key_length, error.InvalidKeySize, ops.decapsulate(allocator, ciphertext, wrong_secret_key));
        try compare.requireRefusal(allocator, mismatch, step_typed_key_length, error.InvalidKeySize, ops.importSecretKey(allocator, wrong_secret_key));

        // A seed one byte short or long. Without seeded forms the refusal is SeedNotSupported.
        const wrong_key_seed = try compare.resized(allocator, key_seed, delta);
        defer compare.wipeFree(allocator, wrong_key_seed);
        const wrong_seed_error: oqs.OqsError = if (expects_seeds) error.InvalidKeySize else error.SeedNotSupported;
        try compare.requireRefusal(allocator, mismatch, step_seed_length, wrong_seed_error, ops.coreKeyPairFromSeed(allocator, wrong_key_seed));
        try compare.requireRefusal(allocator, mismatch, step_seed_length, wrong_seed_error, ops.generateKeyPairFromSeed(allocator, wrong_key_seed));
        const wrong_encapsulation_seed = try compare.resized(allocator, encapsulation_seed, delta);
        defer compare.wipeFree(allocator, wrong_encapsulation_seed);
        try compare.requireRefusal(allocator, mismatch, step_seed_length, wrong_seed_error, ops.coreEncapsulateWithSeed(allocator, public_key, wrong_encapsulation_seed));
        try compare.requireRefusal(allocator, mismatch, step_seed_length, wrong_seed_error, ops.encapsulateWithSeed(allocator, public_key, wrong_encapsulation_seed));
    }
    // An empty key.
    try compare.requireRefusal(allocator, mismatch, step_typed_key_length, error.InvalidKeySize, ops.importPublicKey(allocator, &.{}));
    try compare.requireRefusal(allocator, mismatch, step_typed_key_length, error.InvalidKeySize, ops.importSecretKey(allocator, &.{}));
}
