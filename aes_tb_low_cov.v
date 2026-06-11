// =============================================================================
// Project      : AES-128 Encryption System
// File         : aes_tb_low_cov.v
// Description  : Minimal testbench — single test vector, no coverage model
//                Demonstrates LOW code/functional coverage (~30-40%)
//
// What this TB misses:
//   - FSM states S_DONE never explicitly observed
//   - No reset-recovery path exercised
//   - No back-to-back transactions
//   - No timeout / error path
//   - No covergroup / coverpoint defined
//   - S-Box input space: only ~48 unique byte values stimulated
// Author       : Nam
// =============================================================================

`timescale 1ns/1ps

module aes_tb_low_cov;

    reg          clk;
    reg          rst_n;
    reg          start;
    reg  [127:0] plaintext;
    reg  [127:0] key;
    wire [127:0] ciphertext;
    wire         done;

    aes_top u_dut (
        .clk       (clk),
        .rst_n     (rst_n),
        .start     (start),
        .plaintext (plaintext),
        .key       (key),
        .ciphertext(ciphertext),
        .done      (done)
    );

    initial clk = 0;
    always #5 clk = ~clk;

    // -------------------------------------------------------------------------
    // No covergroup defined — coverage tool sees 0 functional bins
    // -------------------------------------------------------------------------

    initial begin
        $display("=================================================");
        $display("  AES-128 Low-Coverage Testbench");
        $display("=================================================");

        // Reset
        rst_n     = 0;
        start     = 0;
        plaintext = 0;
        key       = 0;
        repeat(2) @(negedge clk);   // Only 2 reset cycles — barely exercises rst_n
        rst_n = 1;
        @(negedge clk);

        // --- Single test vector (FIPS-197 Appendix B) ---
        // Only TV0 is applied. S_IDLE → S_KEYEXP → S_INIT → S_ROUND(x9) → S_FINAL
        // S_DONE is visited but never checked — effectively invisible to checker
        @(negedge clk);
        plaintext = 128'h3243F6A8885A308D313198A2E0370734;
        key       = 128'h2B7E151628AED2A6ABF7158809CF4F3C;
        start     = 1'b1;
        @(negedge clk);
        start = 1'b0;

        // Wait for done — no timeout guard
        wait(done);
        @(negedge clk);

        if (ciphertext === 128'h3925841D02DC09FBDC118597196A0B32)
            $display("[PASS] TV0 | CT = %h", ciphertext);
        else
            $display("[FAIL] TV0 | GOT = %h", ciphertext);

        $finish;
    end

endmodule
