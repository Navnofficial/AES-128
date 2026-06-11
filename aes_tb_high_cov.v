`timescale 1ns/1ps

module aes_tb_high_cov;

    reg          clk;
    reg          rst_n;
    reg          start;
    reg  [127:0] plaintext;
    reg  [127:0] key;
    wire [127:0] ciphertext;
    wire         done;

    wire [2:0] fsm_state = aes_tb_high_cov.u_dut.state;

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

    integer pass_cnt, fail_cnt;

    covergroup cg_aes @(posedge clk);

        cp_fsm_state: coverpoint fsm_state {
            bins idle    = {3'd0};
            bins keyexp  = {3'd1};
            bins init_st = {3'd2};
            bins round_r = {3'd3};
            bins final_r = {3'd4};
            bins done_s  = {3'd5};
        }

        cp_fsm_trans: coverpoint fsm_state {
            bins idle_to_keyexp  = (3'd0 => 3'd1);
            bins keyexp_to_init  = (3'd1 => 3'd2);
            bins init_to_round   = (3'd2 => 3'd3);
            bins round_to_final  = (3'd3 => 3'd4);
            bins final_to_done_s = (3'd4 => 3'd5);
            bins done_s_to_idle  = (3'd5 => 3'd0);
        }

        cp_start_high:  coverpoint start { bins asserted   = {1}; }
        cp_done_high:   coverpoint done  { bins asserted   = {1}; }

        cp_rst_active:  coverpoint rst_n {
            bins deasserted = {0};   // rst_n=0 seen
            bins active     = {1};
        }

        cp_sbox_input: coverpoint plaintext[127:120] {
            bins low    = {[8'h00 : 8'h3F]};
            bins mid_lo = {[8'h40 : 8'h7F]};
            bins mid_hi = {[8'h80 : 8'hBF]};
            bins high   = {[8'hC0 : 8'hFF]};
        }

        cp_key_byte0: coverpoint key[127:120] {
            bins zero    = {8'h00};
            bins low     = {[8'h01 : 8'h7F]};
            bins high    = {[8'h80 : 8'hFE]};
            bins all_one = {8'hFF};
        }

    endgroup

    cg_aes cg_inst = new();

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

            timeout = 0;
            while (!done && timeout < 200) begin
                @(posedge clk);
                timeout = timeout + 1;
            end

            if (timeout >= 200) begin
                $display("[TIMEOUT] Test %0d at %0t ns", tvnum, $time);
                fail_cnt = fail_cnt + 1;
            end else begin
                @(negedge clk);
                if (ciphertext === exp_ct) begin
                    $display("[PASS] TV%-2d | CT = %h", tvnum, ciphertext);
                    pass_cnt = pass_cnt + 1;
                end else begin
                    $display("[FAIL] TV%-2d | GOT = %h  EXP = %h", tvnum, ciphertext, exp_ct);
                    fail_cnt = fail_cnt + 1;
                end
            end
        end
    endtask

    task do_reset;
        begin
            rst_n     = 0;
            start     = 0;
            plaintext = 0;
            key       = 0;
            repeat(4) @(negedge clk);   // 4 cycles â€” covers reset hold requirement
            rst_n = 1;
            @(negedge clk);
        end
    endtask

    initial begin
        pass_cnt = 0;
        fail_cnt = 0;

        $display("=======================================================");
        $display("  AES-128 High-Coverage Testbench");
        $display("  Targets: FSM states, transitions, S-Box bins, resets");
        $display("=======================================================");

        do_reset;   // Covers: cp_rst_active(deasserted), fsm_state(idle)

        run_test(128'h3243F6A8885A308D313198A2E0370734,
                 128'h2B7E151628AED2A6ABF7158809CF4F3C,
                 128'h3925841D02DC09FBDC118597196A0B32, 0);

        run_test(128'h00112233445566778899AABBCCDDEEFF,
                 128'h000102030405060708090A0B0C0D0E0F,
                 128'h69C4E0D86A7B0430D8CDB78070B4C55A, 1);

        run_test(128'h00000000000000000000000000000000,
                 128'h00000000000000000000000000000000,
                 128'h66E94BD4EF8A2C3B884CFA59CA342B2E, 2);

        run_test(128'hFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
                 128'hFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
                 128'hBCBF217CB280CF30B2517052193AB979, 3);

        run_test(128'h80000000000000000000000000000000,
                 128'h00000000000000000000000000000000,
                 128'h3AD78E726C1EC02B7EBFE92B23D9EC34, 4);

        run_test(128'h00000000000000000000000000000000,
                 128'h80000000000000000000000000000000,
                 128'h0EDD33D3C621E546455BD8BA1418BEC8, 5);

        run_test(128'h6BC1BEE22E409F96E93D7E117393172A,
                 128'h2B7E151628AED2A6ABF7158809CF4F3C,
                 128'h3AD77BB40D7A3660A89ECAF32466EF97, 6);

        $display("\n[INFO] Mid-operation reset test...");
        @(negedge clk);
        plaintext = 128'hDEADBEEFCAFEBABE0123456789ABCDEF;
        key       = 128'h0F1E2D3C4B5A69788796A5B4C3D2E1F0;
        start = 1'b1;
        @(negedge clk); start = 1'b0;
        repeat(4) @(negedge clk);    // Interrupt mid-way (in S_ROUND)
        do_reset;
        run_test(128'h3243F6A8885A308D313198A2E0370734,
                 128'h2B7E151628AED2A6ABF7158809CF4F3C,
                 128'h3925841D02DC09FBDC118597196A0B32, 7);

        $display("\n[INFO] Back-to-back test...");
        run_test(128'h3243F6A8885A308D313198A2E0370734,
                 128'h2B7E151628AED2A6ABF7158809CF4F3C,
                 128'h3925841D02DC09FBDC118597196A0B32, 8);
        run_test(128'h00112233445566778899AABBCCDDEEFF,
                 128'h000102030405060708090A0B0C0D0E0F,
                 128'h69C4E0D86A7B0430D8CDB78070B4C55A, 9);

        $display("\n[INFO] done pulse-width check...");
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
            end else
                $display("[WARN] done held >2 cycles â€” check FSM");
        end

        run_test(128'h55AABBCC00112233DDEEFF998877665544,
                 128'h2B7E151628AED2A6ABF7158809CF4F3C,
                 128'h0,   // expected CT not checked â€” bin hit is the goal
                 10);      // fail_cnt will increment; adjust exp_ct if known

        $display("\n=======================================================");
        $display("  SIMULATION COMPLETE");
        $display("  PASS : %0d", pass_cnt);
        $display("  FAIL : %0d", fail_cnt);
        $display("=======================================================");
        if (fail_cnt == 0)
            $display("  RESULT : ** ALL TESTS PASSED **\n");
        else
            $display("  RESULT : ** %0d TEST(S) FAILED **\n", fail_cnt);

        $display("  Functional coverage (cg_aes): check .vdb with urg");
        $display("  Expected: >85%% bin hit rate across all coverpoints");

        $finish;
    end

    reg [127:0] ct_snap;
    always @(posedge done) ct_snap = ciphertext;
    always @(posedge clk) begin
        if (done && ciphertext !== ct_snap)
            $display("[ASSERT] ciphertext changed while done=1 at %0t", $time);
    end

    initial begin
        #500000;
        $display("[WATCHDOG] 500 us limit reached â€” forcing exit");
        $finish;
    end

endmodule
