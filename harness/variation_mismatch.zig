//! The record of one failed variation check.
const std = @import("std");

/// What a variation check found: the algorithm, the case, the seed, the step
/// and a short detail.
///
/// The detail holds lengths, names of errors and yes or no, never key,
/// secret or shared secret bytes. The step is a fixed text, and the detail is
/// kept in the record, so the record needs no allocator.
pub const VariationMismatch = struct {
    /// The error a check returns after it recorded a mismatch.
    pub const Failure = error{VariationMismatch};

    algorithm: []const u8 = "",
    case_number: u64 = 0,
    seed: u64 = 0,
    step: []const u8 = "",
    detail_buffer: [200]u8 = @splat(0),
    detail_length: usize = 0,

    /// Starts a record for a case. The checks fill in the step and detail.
    pub fn init(algorithm: []const u8, case_number: u64, seed: u64) VariationMismatch {
        return .{ .algorithm = algorithm, .case_number = case_number, .seed = seed };
    }

    /// Records the failed `step` with a detail made from `format` and `args`,
    /// and returns the error the check passes on. A detail longer than the
    /// buffer is cut.
    pub fn fail(self: *VariationMismatch, step: []const u8, comptime format: []const u8, args: anytype) Failure {
        self.step = step;
        const text = std.fmt.bufPrint(&self.detail_buffer, format, args) catch self.detail_buffer[0..self.detail_buffer.len];
        self.detail_length = text.len;
        return error.VariationMismatch;
    }

    /// The detail of the failed step.
    pub fn detail(self: *const VariationMismatch) []const u8 {
        return self.detail_buffer[0..self.detail_length];
    }

    /// Writes the one-line report. It names the case so it can be repeated
    /// with `OQS_VARIATION_ONLY`, `OQS_VARIATION_CASES` and `OQS_VARIATION_SEED`.
    pub fn write(self: *const VariationMismatch, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print(
            "VARIATION MISMATCH {s} case {d} seed 0x{x} step {s}: {s} (repeat with OQS_VARIATION_ONLY={s} OQS_VARIATION_CASES={d} OQS_VARIATION_SEED=0x{x})\n",
            .{ self.algorithm, self.case_number, self.seed, self.step, self.detail(), self.algorithm, self.case_number + 1, self.seed },
        );
    }
};
