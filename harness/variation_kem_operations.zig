//! The wrapper operations a KEM variation case calls, as a table of functions.
const std = @import("std");
const oqs = @import("oqs");

const Allocator = std.mem.Allocator;
const OqsError = oqs.OqsError;

/// The operations of the Zig wrapper that one KEM case compares with the raw C
/// library. `forTyped` fills the table from a typed `oqs.kem` algorithm and the
/// core `oqs.Kem`, so the harness checks the API a caller uses. A test copies
/// the table and swaps one function for a wrong one, to show that the case
/// fails when the wrapper misbehaves.
///
/// Every slice a function returns is owned by the caller, who wipes the secret
/// ones. The `core` functions go to `oqs.Kem`, which takes keys of any length,
/// so a case can hand it a wrong length. The others go through the typed
/// wrapper, whose keys are checked on import.
pub const VariationKemOperations = struct {
    /// A generated key pair, owned by the caller.
    pub const KeyPair = struct { public_key: []u8, secret_key: []u8 };
    /// An encapsulation, owned by the caller.
    pub const Encapsulation = struct { ciphertext: []u8, shared_secret: []u8 };

    algorithm_name: [:0]const u8,
    generateKeyPair: *const fn (Allocator) OqsError!KeyPair,
    generateKeyPairFromSeed: *const fn (Allocator, []const u8) OqsError!KeyPair,
    encapsulate: *const fn (Allocator, []const u8) OqsError!Encapsulation,
    encapsulateWithSeed: *const fn (Allocator, []const u8, []const u8) OqsError!Encapsulation,
    decapsulate: *const fn (Allocator, []const u8, []const u8) OqsError![]u8,
    importPublicKey: *const fn (Allocator, []const u8) OqsError!void,
    importSecretKey: *const fn (Allocator, []const u8) OqsError!void,
    coreKeyPairFromSeed: *const fn (Allocator, []const u8) OqsError!KeyPair,
    coreEncapsulate: *const fn (Allocator, []const u8) OqsError!Encapsulation,
    coreEncapsulateWithSeed: *const fn (Allocator, []const u8, []const u8) OqsError!Encapsulation,
    coreDecapsulate: *const fn (Allocator, []const u8, []const u8) OqsError![]u8,

    /// The table for the typed algorithm `T`, such as `oqs.kem.MlKem512`.
    pub fn forTyped(comptime T: type) VariationKemOperations {
        const Impl = struct {
            fn generateKeyPair(allocator: Allocator) OqsError!KeyPair {
                const kp = try T.generateKeyPair(allocator);
                return .{ .public_key = kp.public_key.bytes, .secret_key = kp.secret_key.bytes };
            }

            fn generateKeyPairFromSeed(allocator: Allocator, seed: []const u8) OqsError!KeyPair {
                const kp = try T.generateKeyPairFromSeed(allocator, seed);
                return .{ .public_key = kp.public_key.bytes, .secret_key = kp.secret_key.bytes };
            }

            fn encapsulate(allocator: Allocator, public_key: []const u8) OqsError!Encapsulation {
                var key = try T.PublicKey.fromBytes(allocator, public_key);
                defer key.deinit();
                const enc = try key.encapsulate();
                return .{ .ciphertext = enc.ciphertext, .shared_secret = enc.shared_secret.bytes };
            }

            fn encapsulateWithSeed(allocator: Allocator, public_key: []const u8, seed: []const u8) OqsError!Encapsulation {
                var key = try T.PublicKey.fromBytes(allocator, public_key);
                defer key.deinit();
                const enc = try key.encapsulateWithSeed(seed);
                return .{ .ciphertext = enc.ciphertext, .shared_secret = enc.shared_secret.bytes };
            }

            fn decapsulate(allocator: Allocator, ciphertext: []const u8, secret_key: []const u8) OqsError![]u8 {
                var key = try T.SecretKey.fromBytes(allocator, secret_key);
                defer key.deinit();
                const secret = try key.decapsulate(ciphertext);
                return secret.bytes;
            }

            fn importPublicKey(allocator: Allocator, raw: []const u8) OqsError!void {
                var key = try T.PublicKey.fromBytes(allocator, raw);
                key.deinit();
            }

            fn importSecretKey(allocator: Allocator, raw: []const u8) OqsError!void {
                var key = try T.SecretKey.fromBytes(allocator, raw);
                key.deinit();
            }

            fn coreKeyPairFromSeed(allocator: Allocator, seed: []const u8) OqsError!KeyPair {
                var kem = try oqs.Kem.init(allocator, T.algorithm_name);
                defer kem.deinit();
                const kp = try kem.keypairFromSeed(seed);
                return .{ .public_key = kp.public_key, .secret_key = kp.secret_key };
            }

            fn coreEncapsulate(allocator: Allocator, public_key: []const u8) OqsError!Encapsulation {
                var kem = try oqs.Kem.init(allocator, T.algorithm_name);
                defer kem.deinit();
                const enc = try kem.encaps(public_key);
                return .{ .ciphertext = enc.ciphertext, .shared_secret = enc.shared_secret };
            }

            fn coreEncapsulateWithSeed(allocator: Allocator, public_key: []const u8, seed: []const u8) OqsError!Encapsulation {
                var kem = try oqs.Kem.init(allocator, T.algorithm_name);
                defer kem.deinit();
                const enc = try kem.encapsFromSeed(public_key, seed);
                return .{ .ciphertext = enc.ciphertext, .shared_secret = enc.shared_secret };
            }

            fn coreDecapsulate(allocator: Allocator, ciphertext: []const u8, secret_key: []const u8) OqsError![]u8 {
                var kem = try oqs.Kem.init(allocator, T.algorithm_name);
                defer kem.deinit();
                return kem.decaps(ciphertext, secret_key);
            }
        };
        return .{
            .algorithm_name = T.algorithm_name,
            .generateKeyPair = Impl.generateKeyPair,
            .generateKeyPairFromSeed = Impl.generateKeyPairFromSeed,
            .encapsulate = Impl.encapsulate,
            .encapsulateWithSeed = Impl.encapsulateWithSeed,
            .decapsulate = Impl.decapsulate,
            .importPublicKey = Impl.importPublicKey,
            .importSecretKey = Impl.importSecretKey,
            .coreKeyPairFromSeed = Impl.coreKeyPairFromSeed,
            .coreEncapsulate = Impl.coreEncapsulate,
            .coreEncapsulateWithSeed = Impl.coreEncapsulateWithSeed,
            .coreDecapsulate = Impl.coreDecapsulate,
        };
    }
};
