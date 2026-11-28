//! The variation checks of the parity harness: a seeded case of one KEM or one
//! signature scheme, compared between the raw C library and the Zig wrapper,
//! with hostile inputs. The `variation` harness runs them over every enabled
//! algorithm and the tests run them over a sample.
pub const VariationGenerator = @import("variation_generator.zig").VariationGenerator;
pub const VariationMismatch = @import("variation_mismatch.zig").VariationMismatch;
pub const VariationKemOperations = @import("variation_kem_operations.zig").VariationKemOperations;
pub const VariationSigOperations = @import("variation_sig_operations.zig").VariationSigOperations;
pub const compare = @import("variation_compare.zig");
const kem_checks = @import("variation_kem_checks.zig");
const sig_checks = @import("variation_sig_checks.zig");

/// Runs one seeded and hostile case of one KEM. See `variation_kem_checks.zig`.
pub const checkKemCase = kem_checks.checkKemCase;
/// Runs one seeded and hostile case of one signature scheme. See `variation_sig_checks.zig`.
pub const checkSigCase = sig_checks.checkSigCase;
/// The error a case returns: a recorded mismatch, or no memory.
pub const CaseError = kem_checks.CaseError;
/// True for the KEMs that have seeded forms, as written out by hand.
pub const hasSeededForms = kem_checks.hasSeededForms;
/// True for the signature schemes that take a context, as written out by hand.
pub const takesContext = sig_checks.takesContext;

test {
    _ = compare;
}
