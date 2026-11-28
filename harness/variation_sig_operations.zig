//! The wrapper operations a signature variation case calls, as a table of functions.
const std = @import("std");
const oqs = @import("oqs");

const Allocator = std.mem.Allocator;
const OqsError = oqs.OqsError;

/// The operations of the Zig wrapper that one signature case compares with the
/// raw C library. `forTyped` fills the table from a typed `oqs.sig` algorithm
/// and the core `oqs.Sig`, so the harness checks the API a caller uses. A test
/// copies the table and swaps one function for a wrong one, to show that the
/// case fails when the wrapper misbehaves.
///
/// Every slice a function returns is owned by the caller, who wipes the secret
/// ones. The `core` functions go to `oqs.Sig`, which takes keys of any length,
/// so a case can hand it a wrong length. The others go through the typed
/// wrapper, whose keys are checked on import.
pub const VariationSigOperations = struct {
    /// A generated key pair, owned by the caller.
    pub const KeyPair = struct { public_key: []u8, secret_key: []u8 };

    algorithm_name: [:0]const u8,
    generateKeyPair: *const fn (Allocator) OqsError!KeyPair,
    sign: *const fn (Allocator, []const u8, []const u8) OqsError![]u8,
    signWithContext: *const fn (Allocator, []const u8, []const u8, []const u8) OqsError![]u8,
    verify: *const fn (Allocator, []const u8, []const u8, []const u8) OqsError!bool,
    verifyWithContext: *const fn (Allocator, []const u8, []const u8, []const u8, []const u8) OqsError!bool,
    importPublicKey: *const fn (Allocator, []const u8) OqsError!void,
    importSecretKey: *const fn (Allocator, []const u8) OqsError!void,
    coreSign: *const fn (Allocator, []const u8, []const u8) OqsError![]u8,
    coreSignWithContext: *const fn (Allocator, []const u8, []const u8, []const u8) OqsError![]u8,
    coreVerify: *const fn (Allocator, []const u8, []const u8, []const u8) OqsError!bool,
    coreVerifyWithContext: *const fn (Allocator, []const u8, []const u8, []const u8, []const u8) OqsError!bool,

    /// The table for the typed algorithm `T`, such as `oqs.sig.MlDsa44`.
    ///
    /// The arguments of `sign` are the message and the secret key. Those of
    /// `signWithContext` are the message, the context and the secret key.
    /// Those of `verify` are the message, the signature and the public key.
    /// Those of `verifyWithContext` are the message, the signature, the
    /// context and the public key.
    pub fn forTyped(comptime T: type) VariationSigOperations {
        const Impl = struct {
            fn generateKeyPair(allocator: Allocator) OqsError!KeyPair {
                const kp = try T.generateKeyPair(allocator);
                return .{ .public_key = kp.public_key.bytes, .secret_key = kp.secret_key.bytes };
            }

            fn sign(allocator: Allocator, message: []const u8, secret_key: []const u8) OqsError![]u8 {
                var key = try T.SecretKey.fromBytes(allocator, secret_key);
                defer key.deinit();
                const signature = try key.sign(message);
                return signature.bytes;
            }

            fn signWithContext(allocator: Allocator, message: []const u8, context: []const u8, secret_key: []const u8) OqsError![]u8 {
                var key = try T.SecretKey.fromBytes(allocator, secret_key);
                defer key.deinit();
                const signature = try key.signWithContext(message, context);
                return signature.bytes;
            }

            fn verify(allocator: Allocator, message: []const u8, signature: []const u8, public_key: []const u8) OqsError!bool {
                var key = try T.PublicKey.fromBytes(allocator, public_key);
                defer key.deinit();
                return key.isValidSignature(message, signature);
            }

            fn verifyWithContext(allocator: Allocator, message: []const u8, signature: []const u8, context: []const u8, public_key: []const u8) OqsError!bool {
                var key = try T.PublicKey.fromBytes(allocator, public_key);
                defer key.deinit();
                return key.isValidSignatureWithContext(message, signature, context);
            }

            fn importPublicKey(allocator: Allocator, raw: []const u8) OqsError!void {
                var key = try T.PublicKey.fromBytes(allocator, raw);
                key.deinit();
            }

            fn importSecretKey(allocator: Allocator, raw: []const u8) OqsError!void {
                var key = try T.SecretKey.fromBytes(allocator, raw);
                key.deinit();
            }

            fn coreSign(allocator: Allocator, message: []const u8, secret_key: []const u8) OqsError![]u8 {
                var sig = try oqs.Sig.init(allocator, T.algorithm_name);
                defer sig.deinit();
                return sig.sign(message, secret_key);
            }

            fn coreSignWithContext(allocator: Allocator, message: []const u8, context: []const u8, secret_key: []const u8) OqsError![]u8 {
                var sig = try oqs.Sig.init(allocator, T.algorithm_name);
                defer sig.deinit();
                return sig.signWithContext(message, context, secret_key);
            }

            fn coreVerify(allocator: Allocator, message: []const u8, signature: []const u8, public_key: []const u8) OqsError!bool {
                var sig = try oqs.Sig.init(allocator, T.algorithm_name);
                defer sig.deinit();
                return sig.verify(message, signature, public_key);
            }

            fn coreVerifyWithContext(allocator: Allocator, message: []const u8, signature: []const u8, context: []const u8, public_key: []const u8) OqsError!bool {
                var sig = try oqs.Sig.init(allocator, T.algorithm_name);
                defer sig.deinit();
                return sig.verifyWithContext(message, signature, context, public_key);
            }
        };
        return .{
            .algorithm_name = T.algorithm_name,
            .generateKeyPair = Impl.generateKeyPair,
            .sign = Impl.sign,
            .signWithContext = Impl.signWithContext,
            .verify = Impl.verify,
            .verifyWithContext = Impl.verifyWithContext,
            .importPublicKey = Impl.importPublicKey,
            .importSecretKey = Impl.importSecretKey,
            .coreSign = Impl.coreSign,
            .coreSignWithContext = Impl.coreSignWithContext,
            .coreVerify = Impl.coreVerify,
            .coreVerifyWithContext = Impl.coreVerifyWithContext,
        };
    }
};
