//! One seeded variation case of one signature scheme, with the hostile inputs of the wrapper.
//!
//! The case follows the liboqs-rust parity tool, so the ports agree on what a
//! variation is. The raw C library is the oracle, called through `c_api`, and
//! the Zig wrapper is what is checked. Each side gets the same KAT entropy
//! before its call, so the key pair and the signature must match byte for
//! byte, and each side must verify the signature of the other.
//!
//! The hostile inputs come after, on the objects the case already made. C
//! cannot be called with a key of the wrong length without reading out of
//! bounds, so for a wrong length the expected error is written here by hand
//! and the wrapper must return exactly that one. For a hostile signature or
//! context the two verdicts must be equal, and a verdict of yes is a failure
//! for the inputs that cannot verify.
const std = @import("std");
const oqs = @import("oqs");
const c = @import("c_api");
const VariationGenerator = @import("variation_generator.zig").VariationGenerator;
const VariationMismatch = @import("variation_mismatch.zig").VariationMismatch;
const VariationSigOperations = @import("variation_sig_operations.zig").VariationSigOperations;
const compare = @import("variation_compare.zig");

/// What a case returns: a recorded mismatch, or no memory.
pub const CaseError = compare.Failure || std.mem.Allocator.Error;

/// True for the schemes that take a context string in liboqs 0.16.0, written
/// out by hand: ML-DSA and SLH-DSA.
pub fn takesContext(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "ML-DSA-") or std.mem.startsWith(u8, name, "SLH_DSA_");
}

// Only ML-DSA claims strong unforgeability, so only there is a changed
// signature sure to fail. The other schemes agree between C and the wrapper.
fn claimsStrongUnforgeability(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "ML-DSA-");
}

// ML-DSA signs in a fraction of a second even in a Debug build, so it gets
// the extra signature under the longest context. SLH-DSA signing is slow.
fn signsQuickly(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "ML-DSA-");
}

const max_context_length = 255;
const no_bytes: []const u8 = &.{};

const step_algorithm = "context support of the algorithm";
const step_key_pair = "key pair";
const step_public_key = "public key";
const step_secret_key = "secret key";
const step_signature = "signature";
const step_refused = "signature under a context the scheme does not take";
const step_c_verifies = "C verification of the wrapper signature";
const step_wrapper_verifies = "wrapper verification of the C signature";
const step_changed_signature = "verification of a changed signature";
const step_changed_message = "verification of a changed message";
const step_longer_context = "verification under a longer context";
const step_short_signature = "verification of a short signature";
const step_empty_signature = "verification of an empty signature";
const step_zero_signature = "verification of an all-zero signature";
const step_ones_signature = "verification of an all-ones signature";
const step_long_signature = "verification of a signature over the maximum length";
const step_trailing_bytes = "verification of a signature with trailing bytes";
const step_public_key_length = "verification with a public key of the wrong length";
const step_secret_key_length = "signing with a secret key of the wrong length";
const step_typed_key_length = "import of a key of the wrong length";
const step_changed_public_key = "verification under a changed public key";
const step_long_context_sign = "signing under a context over 255 bytes";
const step_long_context_verify = "verification under a context over 255 bytes";
const step_boundary_context = "verification under a context of 255 bytes";
const step_boundary_signature = "signature under a context of 255 bytes";
const step_context_refused = "signing under a context with no context support";

fn describe(ok: bool) []const u8 {
    return if (ok) "succeeds" else "fails";
}

// An empty context goes to liboqs as a null pointer with length 0, which is
// the one form a scheme without context support takes.
fn contextPointer(context: []const u8) ?[*]const u8 {
    return if (context.len == 0) null else context.ptr;
}

// The verdict of the raw C library. A null context is the plain form.
//
// liboqs 0.16.0 reads signature bytes of SLH-DSA and CROSS before it checks the signature
// length, so a short or empty signature in its own allocation would be over-read. C therefore
// gets a private copy of a short signature, zero padded to the maximum length, with the real
// length alongside, the same shape the wrapper uses. For every scheme this gives the verdict C
// reaches on the real bytes, because the length is what C checks. A signature over the
// maximum goes as it is, and liboqs returns false for it without reading it.
fn cVerify(allocator: std.mem.Allocator, sig: *const c.OQS_SIG, message: []const u8, signature: []const u8, context: ?[]const u8, public_key: []const u8) std.mem.Allocator.Error!bool {
    var padded: ?[]u8 = null;
    defer if (padded) |buffer| allocator.free(buffer);
    var pointer = signature.ptr;
    if (signature.len < sig.length_signature) {
        const buffer = try allocator.alloc(u8, sig.length_signature);
        padded = buffer;
        @memset(buffer, 0);
        @memcpy(buffer[0..signature.len], signature);
        pointer = buffer.ptr;
    }
    const status = if (context) |text|
        c.OQS_SIG_verify_with_ctx_str(sig, message.ptr, message.len, pointer, signature.len, contextPointer(text), text.len, public_key.ptr)
    else
        c.OQS_SIG_verify(sig, message.ptr, message.len, pointer, signature.len, public_key.ptr);
    return status == c.OQS_SUCCESS;
}

// The verdict of the wrapper in the same form.
fn wrapperVerify(allocator: std.mem.Allocator, ops: VariationSigOperations, message: []const u8, signature: []const u8, context: ?[]const u8, public_key: []const u8) oqs.OqsError!bool {
    if (context) |text| return ops.verifyWithContext(allocator, message, signature, text, public_key);
    return ops.verify(allocator, message, signature, public_key);
}

// The signature of the raw C library, or null when C refuses. The slice has exactly the produced length.
fn cSign(allocator: std.mem.Allocator, sig: *const c.OQS_SIG, message: []const u8, context: ?[]const u8, secret_key: []const u8) std.mem.Allocator.Error!?[]u8 {
    const buffer = try allocator.alloc(u8, sig.length_signature);
    defer allocator.free(buffer);
    var length: usize = 0;
    const status = if (context) |text|
        c.OQS_SIG_sign_with_ctx_str(sig, buffer.ptr, &length, message.ptr, message.len, contextPointer(text), text.len, secret_key.ptr)
    else
        c.OQS_SIG_sign(sig, buffer.ptr, &length, message.ptr, message.len, secret_key.ptr);
    if (status != c.OQS_SUCCESS) return null;
    return try allocator.dupe(u8, buffer[0..length]);
}

fn wrapperSign(allocator: std.mem.Allocator, ops: VariationSigOperations, message: []const u8, context: ?[]const u8, secret_key: []const u8) oqs.OqsError![]u8 {
    if (context) |text| return ops.signWithContext(allocator, message, text, secret_key);
    return ops.sign(allocator, message, secret_key);
}

/// Runs case `case_number` of the signature scheme that `ops` wraps, under
/// the run seed `run_seed`. A failed expectation is recorded in `mismatch`
/// and returned as `error.VariationMismatch`. The detail of a mismatch holds
/// no secret bytes.
pub fn checkSigCase(allocator: std.mem.Allocator, ops: VariationSigOperations, run_seed: u64, case_number: u64, mismatch: *VariationMismatch) CaseError!void {
    const name = ops.algorithm_name;
    mismatch.* = VariationMismatch.init(name, case_number, run_seed);

    const sig = c.OQS_SIG_new(name.ptr) orelse return mismatch.fail("algorithm", "C does not know the algorithm", .{});
    defer c.OQS_SIG_free(sig);
    const supports_context = sig.*.sig_with_ctx_support;
    if (supports_context != takesContext(name))
        return mismatch.fail(step_algorithm, "C says {s}, expected {s}", .{ if (supports_context) "yes" else "no", if (takesContext(name)) "yes" else "no" });

    // The draws, in the order of the liboqs-rust parity tool.
    var generator = VariationGenerator.forCase(run_seed, name, case_number);
    const key_entropy = generator.entropy();
    const signing_entropy = generator.entropy();
    const message = try generator.bytes(allocator, generator.messageLength());
    defer allocator.free(message);
    const context = try generator.bytes(allocator, generator.contextLength(supports_context));
    defer allocator.free(context);
    var signed_context: ?[]const u8 = if (generator.usesContextForm(context.len)) context else null;

    // The key pair from entropy. Both sides must succeed, so a case cannot pass by both saying no.
    const c_public_key = try allocator.alloc(u8, sig.*.length_public_key);
    defer allocator.free(c_public_key);
    const c_secret_key = try allocator.alloc(u8, sig.*.length_secret_key);
    defer compare.wipeFree(allocator, c_secret_key);
    oqs.testing.seedKat(&key_entropy);
    const c_key_pair_ok = c.OQS_SIG_keypair(sig, c_public_key.ptr, c_secret_key.ptr) == c.OQS_SUCCESS;
    oqs.testing.seedKat(&key_entropy);
    const wrapper_pair = ops.generateKeyPair(allocator) catch |err|
        return mismatch.fail(step_key_pair, "C {s}, the wrapper fails with {s}", .{ describe(c_key_pair_ok), @errorName(err) });
    defer allocator.free(wrapper_pair.public_key);
    defer compare.wipeFree(allocator, wrapper_pair.secret_key);
    if (!c_key_pair_ok) return mismatch.fail(step_key_pair, "C fails and the wrapper succeeds", .{});
    try compare.requireSameBytes(mismatch, step_public_key, c_public_key, wrapper_pair.public_key);
    try compare.requireSameBytes(mismatch, step_secret_key, c_secret_key, wrapper_pair.secret_key);

    // A scheme without context support must refuse a non-empty context on both sides. The case
    // then goes on with the plain form, so the later steps still have a real signature.
    if (signed_context) |text| {
        if (!supports_context and text.len > 0) {
            oqs.testing.seedKat(&signing_entropy);
            const c_refused = try cSign(allocator, sig, message, text, c_secret_key);
            if (c_refused) |bytes| {
                allocator.free(bytes);
                return mismatch.fail(step_refused, "C signs under a context of {d} bytes", .{text.len});
            }
            oqs.testing.seedKat(&signing_entropy);
            try compare.requireRefusal(allocator, mismatch, step_refused, error.ContextNotSupported, wrapperSign(allocator, ops, message, text, wrapper_pair.secret_key));
            signed_context = null;
        }
    }

    // The signature, from the same entropy on both sides.
    oqs.testing.seedKat(&signing_entropy);
    const c_signature = (try cSign(allocator, sig, message, signed_context, c_secret_key)) orelse
        return mismatch.fail(step_signature, "C fails to sign", .{});
    defer allocator.free(c_signature);
    oqs.testing.seedKat(&signing_entropy);
    const wrapper_signature = wrapperSign(allocator, ops, message, signed_context, wrapper_pair.secret_key) catch |err|
        return mismatch.fail(step_signature, "C succeeds, the wrapper fails with {s}", .{@errorName(err)});
    defer allocator.free(wrapper_signature);
    try compare.requireSameBytes(mismatch, step_signature, c_signature, wrapper_signature);

    // Each side verifies the signature of the other side. Both must accept.
    if (!try cVerify(allocator, sig, message, wrapper_signature, signed_context, c_public_key))
        return mismatch.fail(step_c_verifies, "C rejects it", .{});
    const wrapper_accepts = wrapperVerify(allocator, ops, message, c_signature, signed_context, wrapper_pair.public_key) catch |err|
        return mismatch.fail(step_wrapper_verifies, "the wrapper fails with {s}", .{@errorName(err)});
    if (!wrapper_accepts) return mismatch.fail(step_wrapper_verifies, "the wrapper rejects it", .{});

    // Changed inputs: the two verdicts are equal, and the inputs that cannot verify get a no.
    const changed_signature = try generator.withChangedBit(allocator, c_signature);
    defer allocator.free(changed_signature);
    const changed_message = if (message.len == 0) try allocator.dupe(u8, &[_]u8{0}) else try generator.withChangedBit(allocator, message);
    defer allocator.free(changed_message);
    const longer_context = try allocator.alloc(u8, (signed_context orelse no_bytes).len + 1);
    defer allocator.free(longer_context);
    @memcpy(longer_context[0 .. longer_context.len - 1], signed_context orelse no_bytes);
    longer_context[longer_context.len - 1] = @intCast(generator.below(256));
    const short_signature = try compare.resized(allocator, c_signature, -1);
    defer allocator.free(short_signature);

    const changed_signature_c = try cVerify(allocator, sig, message, changed_signature, signed_context, c_public_key);
    const changed_signature_wrapper = wrapperVerify(allocator, ops, message, changed_signature, signed_context, wrapper_pair.public_key);
    if (claimsStrongUnforgeability(name)) {
        try compare.requireRejection(mismatch, step_changed_signature, changed_signature_c, changed_signature_wrapper);
    } else {
        try compare.requireSameVerdict(mismatch, step_changed_signature, changed_signature_c, changed_signature_wrapper);
    }
    try compare.requireRejection(mismatch, step_changed_message, try cVerify(allocator, sig, changed_message, c_signature, signed_context, c_public_key), wrapperVerify(allocator, ops, changed_message, c_signature, signed_context, wrapper_pair.public_key));
    // The longer context is always verified in the context form, even for a plain signature.
    try compare.requireRejection(mismatch, step_longer_context, try cVerify(allocator, sig, message, c_signature, longer_context, c_public_key), wrapperVerify(allocator, ops, message, c_signature, longer_context, wrapper_pair.public_key));
    try compare.requireRejection(mismatch, step_short_signature, try cVerify(allocator, sig, message, short_signature, signed_context, c_public_key), wrapperVerify(allocator, ops, message, short_signature, signed_context, wrapper_pair.public_key));

    try checkHostileSignatures(allocator, mismatch, ops, sig, message, c_signature, signed_context, c_public_key);
    try checkHostileKeys(allocator, mismatch, ops, sig, message, c_signature, signed_context, c_public_key, c_secret_key, &generator);
    try checkHostileContexts(allocator, mismatch, ops, sig, message, c_signature, c_public_key, c_secret_key, signing_entropy);
}

// Hostile signatures under the form of the case: empty, all zero, all ones, over the maximum length,
// and the real one with trailing bytes.
fn checkHostileSignatures(allocator: std.mem.Allocator, mismatch: *VariationMismatch, ops: VariationSigOperations, sig: *const c.OQS_SIG, message: []const u8, signature: []const u8, context: ?[]const u8, public_key: []const u8) CaseError!void {
    const empty: []const u8 = &.{};
    try compare.requireRejection(mismatch, step_empty_signature, try cVerify(allocator, sig, message, empty, context, public_key), wrapperVerify(allocator, ops, message, empty, context, public_key));

    const filled = try allocator.alloc(u8, signature.len);
    defer allocator.free(filled);
    @memset(filled, 0x00);
    try compare.requireRejection(mismatch, step_zero_signature, try cVerify(allocator, sig, message, filled, context, public_key), wrapperVerify(allocator, ops, message, filled, context, public_key));
    @memset(filled, 0xFF);
    try compare.requireRejection(mismatch, step_ones_signature, try cVerify(allocator, sig, message, filled, context, public_key), wrapperVerify(allocator, ops, message, filled, context, public_key));

    // One byte over the maximum, all zero, which cannot verify.
    const over_maximum = try allocator.alloc(u8, sig.length_signature + 1);
    defer allocator.free(over_maximum);
    @memset(over_maximum, 0);
    try compare.requireRejection(mismatch, step_long_signature, try cVerify(allocator, sig, message, over_maximum, context, public_key), wrapperVerify(allocator, ops, message, over_maximum, context, public_key));

    // The real signature with zero bytes after it, up to one over the maximum. Whether liboqs
    // takes trailing bytes is its own business, so the two verdicts only have to be equal.
    @memcpy(over_maximum[0..signature.len], signature);
    try compare.requireSameVerdict(mismatch, step_trailing_bytes, try cVerify(allocator, sig, message, over_maximum, context, public_key), wrapperVerify(allocator, ops, message, over_maximum, context, public_key));
}

// Keys of the wrong length, and a public key with one changed bit.
fn checkHostileKeys(allocator: std.mem.Allocator, mismatch: *VariationMismatch, ops: VariationSigOperations, sig: *const c.OQS_SIG, message: []const u8, signature: []const u8, context: ?[]const u8, public_key: []const u8, secret_key: []const u8, generator: *VariationGenerator) CaseError!void {
    const deltas = [_]isize{ -1, 1 };
    for (deltas) |delta| {
        const wrong_public_key = try compare.resized(allocator, public_key, delta);
        defer allocator.free(wrong_public_key);
        try compare.requireRefusal(allocator, mismatch, step_public_key_length, error.InvalidKeySize, ops.coreVerify(allocator, message, signature, wrong_public_key));
        try compare.requireRefusal(allocator, mismatch, step_public_key_length, error.InvalidKeySize, ops.coreVerifyWithContext(allocator, message, signature, context orelse no_bytes, wrong_public_key));
        try compare.requireRefusal(allocator, mismatch, step_public_key_length, error.InvalidKeySize, ops.verify(allocator, message, signature, wrong_public_key));
        try compare.requireRefusal(allocator, mismatch, step_typed_key_length, error.InvalidKeySize, ops.importPublicKey(allocator, wrong_public_key));

        const wrong_secret_key = try compare.resized(allocator, secret_key, delta);
        defer compare.wipeFree(allocator, wrong_secret_key);
        try compare.requireRefusal(allocator, mismatch, step_secret_key_length, error.InvalidKeySize, ops.coreSign(allocator, message, wrong_secret_key));
        try compare.requireRefusal(allocator, mismatch, step_secret_key_length, error.InvalidKeySize, ops.coreSignWithContext(allocator, message, context orelse no_bytes, wrong_secret_key));
        try compare.requireRefusal(allocator, mismatch, step_secret_key_length, error.InvalidKeySize, ops.sign(allocator, message, wrong_secret_key));
        try compare.requireRefusal(allocator, mismatch, step_typed_key_length, error.InvalidKeySize, ops.importSecretKey(allocator, wrong_secret_key));
    }
    try compare.requireRefusal(allocator, mismatch, step_typed_key_length, error.InvalidKeySize, ops.importPublicKey(allocator, &.{}));
    try compare.requireRefusal(allocator, mismatch, step_typed_key_length, error.InvalidKeySize, ops.importSecretKey(allocator, &.{}));

    // One changed bit of the public key. A bit can sit in padding, so the verdicts only have to be equal.
    const changed_public_key = try generator.withChangedBit(allocator, public_key);
    defer allocator.free(changed_public_key);
    try compare.requireSameVerdict(mismatch, step_changed_public_key, try cVerify(allocator, sig, message, signature, context, changed_public_key), wrapperVerify(allocator, ops, message, signature, context, changed_public_key));
}

// Contexts at and over the limit of 255 bytes, and a context a scheme does not take.
fn checkHostileContexts(allocator: std.mem.Allocator, mismatch: *VariationMismatch, ops: VariationSigOperations, sig: *const c.OQS_SIG, message: []const u8, signature: []const u8, public_key: []const u8, secret_key: []const u8, signing_entropy: [48]u8) CaseError!void {
    const over_limit = try allocator.alloc(u8, max_context_length + 1);
    defer allocator.free(over_limit);
    @memset(over_limit, 0xA5);
    const at_limit = over_limit[0..max_context_length];

    if (!sig.sig_with_ctx_support) {
        // The check for context support comes before the one for the length.
        try compare.requireRefusal(allocator, mismatch, step_context_refused, error.ContextNotSupported, ops.signWithContext(allocator, message, at_limit[0..1], secret_key));
        try compare.requireRefusal(allocator, mismatch, step_context_refused, error.ContextNotSupported, ops.coreSignWithContext(allocator, message, over_limit, secret_key));
        try compare.requireRejection(mismatch, step_long_context_verify, try cVerify(allocator, sig, message, signature, over_limit, public_key), wrapperVerify(allocator, ops, message, signature, over_limit, public_key));
        return;
    }

    // 256 bytes is one over the limit of FIPS 204 and FIPS 205. The wrapper refuses to sign, and
    // neither side verifies.
    try compare.requireRefusal(allocator, mismatch, step_long_context_sign, error.ContextTooLong, ops.signWithContext(allocator, message, over_limit, secret_key));
    try compare.requireRefusal(allocator, mismatch, step_long_context_sign, error.ContextTooLong, ops.coreSignWithContext(allocator, message, over_limit, secret_key));
    try compare.requireRejection(mismatch, step_long_context_verify, try cVerify(allocator, sig, message, signature, over_limit, public_key), wrapperVerify(allocator, ops, message, signature, over_limit, public_key));
    try compare.requireRejection(mismatch, step_boundary_context, try cVerify(allocator, sig, message, signature, at_limit, public_key), wrapperVerify(allocator, ops, message, signature, at_limit, public_key));

    // 255 bytes is the longest context that signs. It signs again only for the quick schemes.
    if (!signsQuickly(ops.algorithm_name)) return;
    oqs.testing.seedKat(&signing_entropy);
    const c_boundary = (try cSign(allocator, sig, message, at_limit, secret_key)) orelse
        return mismatch.fail(step_boundary_signature, "C fails to sign", .{});
    defer allocator.free(c_boundary);
    oqs.testing.seedKat(&signing_entropy);
    const wrapper_boundary = ops.signWithContext(allocator, message, at_limit, secret_key) catch |err|
        return mismatch.fail(step_boundary_signature, "C succeeds, the wrapper fails with {s}", .{@errorName(err)});
    defer allocator.free(wrapper_boundary);
    try compare.requireSameBytes(mismatch, step_boundary_signature, c_boundary, wrapper_boundary);
    try compare.requireAccepted(mismatch, step_boundary_signature, try cVerify(allocator, sig, message, wrapper_boundary, at_limit, public_key), wrapperVerify(allocator, ops, message, c_boundary, at_limit, public_key));
}
