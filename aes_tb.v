// =============================================================================
// Project      : AES-128 Encryption System
// File         : aes_tb.v
// Description  : Self-checking testbench — FIPS-197 KAT + edge cases
//                Compatible: Cadence xrun, Synopsys VCS
// Author       : Nam
// =============================================================================

`timescale 1ns/1ps

module aes_tb;

    // -------------------------------------------------------------------------
    // DUT ports
    // -------------------------------------------------------------------------
    reg          clk;
    reg          rst_n;
    reg          start;
    reg  [127:0] plaintext;
    reg  [127:0] key;
    wire [127:0] ciphertext;
    wire         done;

    // -------------------------------------------------------------------------
    // DUT
    // -------------------------------------------------------------------------
    aes_top u_dut (
        .clk       (clk),
        .rst_n     (rst_n),
        .start     (start),
        .plaintext (plaintext),
        .key       (key),
        .ciphertext(ciphertext),
        .done      (done)
    );

    // Clock: 10 ns period
    initial clk = 0;
    always  #5 clk = ~clk;

    // -------------------------------------------------------------------------
    // Scoreboard
    // -------------------------------------------------------------------------
    integer pass_cnt, fail_cnt;

    // -------------------------------------------------------------------------
    // Known-Answer Test Vectors (FIPS-197 / NIST)
    // All expected CTs verified against Python reference model
    // -------------------------------------------------------------------------
    // TV0: FIPS-197 Appendix B
    //   PT  = 3243F6A8885A308D313198A2E0370734
    //   KEY = 2B7E151628AED2A6ABF7158809CF4F3C
    //   CT  = 3925841D02DC09FBDC118597196A0B32  ← FIPS-197 standard
    //
    // TV1: FIPS-197 Appendix C.1
    //   PT  = 00112233445566778899AABBCCDDEEFF
    //   KEY = 000102030405060708090A0B0C0D0E0F
    //   CT  = 69C4E0D86A7B0430D8CDB78070B4C55A  ← NIST verified
    //
    // TV2: All-zeros
    //   PT  = 00..00  KEY = 00..00
    //   CT  = 66E94BD4EF8A2C3B884CFA59CA342B2E
    //
    // TV3: All-ones
    //   PT  = FF..FF  KEY = FF..FF
    //   CT  = BCBF217CB280CF30B2517052193AB979
    //
    // TV4: Walking-1 PT, zero key
    //   PT  = 80000000000000000000000000000000
    //   KEY = 00..00
    //   CT  = 3AD78E726C1EC02B7EBFE92B23D9EC34
    //
    // TV5: Walking-1 key, zero PT
    //   PT  = 00..00  KEY = 80000000000000000000000000000000
    //   CT  = 0EDD33D3C621E546455BD8BA1418BEC8
    //
    // TV6: NIST AES-128 ECB (from SP 800-38A)
    //   PT  = 6BC1BEE22E409F96E93D7E117393172A
    //   KEY = 2B7E151628AED2A6ABF7158809CF4F3C
    //   CT  = 3AD77BB40D7A3660A89ECAF32466EF97
    // -------------------------------------------------------------------------

    // -------------------------------------------------------------------------
    // Task: run one test vector
    // -------------------------------------------------------------------------
    task run_test;
        input [127:0] pt_in;
        input [127:0] key_in;
        input [127:0] exp_ct;
        input integer tvnum;
        integer timeout;
        begin
            @(negedge clk);
            plaintext = pt_in;
            key       = key_in;
            start     = 1'b1;
            @(negedge clk);
            start = 1'b0;

            // Wait for done with timeout (200 cycles max)
            timeout = 0;
            while (!done && timeout < 200) begin
                @(posedge clk);
                timeout = timeout + 1;
            end

            if (timeout >= 200) begin
                $display("[TIMEOUT] Test %0d at %0t ns", tvnum, $time);
                fail_cnt = fail_cnt + 1;
            end else begin
                @(negedge clk); // settle
                if (ciphertext === exp_ct) begin
                    $display("[PASS] TV%-2d | CT = %h", tvnum, ciphertext);
                    pass_cnt = pass_cnt + 1;
                end else begin
                    $display("[FAIL] TV%-2d | PT  = %h", tvnum, pt_in);
                    $display("             | KEY = %h", key_in);
                    $display("             | EXP = %h", exp_ct);
                    $display("             | GOT = %h", ciphertext);
                    fail_cnt = fail_cnt + 1;
                end
            end
        end
    endtask

    // -------------------------------------------------------------------------
    // Task: reset
    // -------------------------------------------------------------------------
    task do_reset;
        begin
            rst_n     = 0;
            start     = 0;
            plaintext = 0;
            key       = 0;
            repeat(4) @(negedge clk);
            rst_n = 1;
            @(negedge clk);
        end
    endtask

    // -------------------------------------------------------------------------
    // Waveform
    // -------------------------------------------------------------------------
    initial begin
        $dumpfile("aes_tb.vcd");
        $dumpvars(0, aes_tb);
    end

    // -------------------------------------------------------------------------
    // Main stimulus
    // -------------------------------------------------------------------------
    initial begin
        pass_cnt = 0;
        fail_cnt = 0;

        $display("=======================================================");
        $display("  AES-128 Self-Checking Testbench  |  FIPS-197 KAT");
        $display("=======================================================");

        do_reset;

        // --- TV0: FIPS-197 Appendix B ---
        run_test(128'h3243F6A8885A308D313198A2E0370734,
                 128'h2B7E151628AED2A6ABF7158809CF4F3C,
                 128'h3925841D02DC09FBDC118597196A0B32, 0);

        // --- TV1: FIPS-197 Appendix C.1 ---
        run_test(128'h00112233445566778899AABBCCDDEEFF,
                 128'h000102030405060708090A0B0C0D0E0F,
                 128'h69C4E0D86A7B0430D8CDB78070B4C55A, 1);

        // --- TV2: All-zeros ---
        run_test(128'h00000000000000000000000000000000,
                 128'h00000000000000000000000000000000,
                 128'h66E94BD4EF8A2C3B884CFA59CA342B2E, 2);

        // --- TV3: All-ones ---
        run_test(128'hFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
                 128'hFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
                 128'hBCBF217CB280CF30B2517052193AB979, 3);

        // --- TV4: Walking-1 PT ---
        run_test(128'h80000000000000000000000000000000,
                 128'h00000000000000000000000000000000,
                 128'h3AD78E726C1EC02B7EBFE92B23D9EC34, 4);

        // --- TV5: Walking-1 KEY ---
        run_test(128'h00000000000000000000000000000000,
                 128'h80000000000000000000000000000000,
                 128'h0EDD33D3C621E546455BD8BA1418BEC8, 5);

        // --- TV6: NIST SP 800-38A block 1 ---
        run_test(128'h6BC1BEE22E409F96E93D7E117393172A,
                 128'h2B7E151628AED2A6ABF7158809CF4F3C,
                 128'h3AD77BB40D7A3660A89ECAF32466EF97, 6);

        // --- Mid-operation reset recovery ---
        $display("\n[INFO] Mid-operation reset test...");
        @(negedge clk);
        plaintext = 128'hDEADBEEFCAFEBABE0123456789ABCDEF;
        key       = 128'h0F1E2D3C4B5A69788796A5B4C3D2E1F0;
        start = 1'b1;
        @(negedge clk); start = 1'b0;
        repeat(4) @(negedge clk); // interrupt mid-encrypt
        do_reset;
        // Retry TV0 after reset
        run_test(128'h3243F6A8885A308D313198A2E0370734,
                 128'h2B7E151628AED2A6ABF7158809CF4F3C,
                 128'h3925841D02DC09FBDC118597196A0B32, 7);

        // --- Back-to-back (no idle gap between TV0 and TV1) ---
        $display("\n[INFO] Back-to-back test...");
        run_test(128'h3243F6A8885A308D313198A2E0370734,
                 128'h2B7E151628AED2A6ABF7158809CF4F3C,
                 128'h3925841D02DC09FBDC118597196A0B32, 8);
        run_test(128'h00112233445566778899AABBCCDDEEFF,
                 128'h000102030405060708090A0B0C0D0E0F,
                 128'h69C4E0D86A7B0430D8CDB78070B4C55A, 9);

        // --- done de-assertion check ---
        $display("\n[INFO] done pulse width check...");
        @(negedge clk);
        plaintext = 128'h00000000000000000000000000000000;
        key       = 128'h00000000000000000000000000000000;
        start = 1'b1; @(negedge clk); start = 1'b0;
        @(posedge done);
        @(posedge clk);
        if (!done) begin
            $display("[PASS] done de-asserted within 1 cycle");
            pass_cnt = pass_cnt + 1;
        end else begin
            @(posedge clk);
            if (!done) begin
                $display("[PASS] done de-asserted within 2 cycles");
                pass_cnt = pass_cnt + 1;
            end else begin
                $display("[WARN] done held for >2 cycles — check FSM");
            end
        end

        // -------------------------
        $display("\n=======================================================");
        $display("  SIMULATION COMPLETE");
        $display("  PASS : %0d", pass_cnt);
        $display("  FAIL : %0d", fail_cnt);
        $display("=======================================================");
        if (fail_cnt == 0)
            $display("  RESULT : ** ALL TESTS PASSED **\n");
        else
            $display("  RESULT : ** %0d TEST(S) FAILED **\n", fail_cnt);

        $finish;
    end

    // -------------------------------------------------------------------------
    // Concurrent checker: ciphertext must not change while done is high
    // -------------------------------------------------------------------------
    reg [127:0] ct_snap;
    always @(posedge done) ct_snap = ciphertext;
    always @(posedge clk) begin
        if (done && ciphertext !== ct_snap)
            $display("[ASSERT] ciphertext changed while done=1 at %0t", $time);
    end

    // -------------------------------------------------------------------------
    // Global watchdog
    // -------------------------------------------------------------------------
    initial begin
        #500000;
        $display("[WATCHDOG] 500 us limit reached — forcing exit");
        $finish;
    end

endmodule
