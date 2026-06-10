// =============================================================================
// Project      : AES-128 Encryption System
// File         : aes.v
// Standard     : FIPS-197
// Author       : Nam
// =============================================================================

`timescale 1ns/1ps

module aes_top (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [127:0] plaintext,
    input  wire [127:0] key,
    output reg  [127:0] ciphertext,
    output reg          done
);

    // -------------------------------------------------------------------------
    // FSM
    // -------------------------------------------------------------------------
    localparam S_IDLE   = 3'd0;
    localparam S_KEYEXP = 3'd1;
    localparam S_INIT   = 3'd2;
    localparam S_ROUND  = 3'd3;
    localparam S_FINAL  = 3'd4;
    localparam S_DONE   = 3'd5;

    reg [2:0]   state;
    reg [3:0]   round_cnt;
    reg [127:0] state_reg;
    reg [127:0] round_keys [0:10];
    reg         kexp_done;

    // -------------------------------------------------------------------------
    // Key expansion (single-cycle in S_KEYEXP)
    // -------------------------------------------------------------------------
    integer i;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            kexp_done <= 1'b0;
            for (i = 0; i <= 10; i = i+1) round_keys[i] <= 128'd0;
        end else if (state == S_KEYEXP) begin
            round_keys[0]  <= key;
            round_keys[1]  <= key_expand(key,             8'h01);
            round_keys[2]  <= key_expand(key_expand(key,8'h01), 8'h02);
            round_keys[3]  <= key_expand(key_expand(key_expand(key,8'h01),8'h02), 8'h04);
            round_keys[4]  <= key_expand(key_expand(key_expand(key_expand(key,8'h01),8'h02),8'h04), 8'h08);
            round_keys[5]  <= key_expand(key_expand(key_expand(key_expand(key_expand(key,8'h01),8'h02),8'h04),8'h08), 8'h10);
            round_keys[6]  <= key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key,8'h01),8'h02),8'h04),8'h08),8'h10), 8'h20);
            round_keys[7]  <= key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key,8'h01),8'h02),8'h04),8'h08),8'h10),8'h20), 8'h40);
            round_keys[8]  <= key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key,8'h01),8'h02),8'h04),8'h08),8'h10),8'h20),8'h40), 8'h80);
            round_keys[9]  <= key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key,8'h01),8'h02),8'h04),8'h08),8'h10),8'h20),8'h40),8'h80), 8'h1b);
            round_keys[10] <= key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key_expand(key,8'h01),8'h02),8'h04),8'h08),8'h10),8'h20),8'h40),8'h80),8'h1b), 8'h36);
            kexp_done <= 1'b1;
        end else begin
            kexp_done <= 1'b0;
        end
    end

    // -------------------------------------------------------------------------
    // FSM + Datapath
    // -------------------------------------------------------------------------
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state      <= S_IDLE;
            round_cnt  <= 4'd0;
            state_reg  <= 128'd0;
            ciphertext <= 128'd0;
            done       <= 1'b0;
        end else begin
            done <= 1'b0;
            case (state)
                S_IDLE: begin
                    if (start) state <= S_KEYEXP;
                end

                S_KEYEXP: begin
                    if (kexp_done) state <= S_INIT;
                end

                S_INIT: begin
                    state_reg <= plaintext ^ round_keys[0];
                    round_cnt <= 4'd1;
                    state     <= S_ROUND;
                end

                S_ROUND: begin
                    state_reg <= add_round_key(
                                    mix_columns(shift_rows(sub_bytes(state_reg))),
                                    round_keys[round_cnt]);
                    round_cnt <= round_cnt + 4'd1;
                    if (round_cnt == 4'd9) state <= S_FINAL;
                end

                S_FINAL: begin
                    // Round 10: no MixColumns
                    ciphertext <= add_round_key(
                                     shift_rows(sub_bytes(state_reg)),
                                     round_keys[10]);
                    done  <= 1'b1;
                    state <= S_DONE;
                end

                S_DONE: begin
                    state <= S_IDLE;
                end

                default: state <= S_IDLE;
            endcase
        end
    end

    // =========================================================================
    // AES Functions
    // =========================================================================

    // -------------------------------------------------------------------------
    // SubBytes — apply S-Box to all 16 bytes
    // 128-bit layout: byte0 = bits[127:120], byte1 = bits[119:112], ..., byte15 = bits[7:0]
    // -------------------------------------------------------------------------
    function [127:0] sub_bytes;
        input [127:0] in;
        integer b;
        reg [127:0] out;
        begin
            out = 128'd0;
            for (b = 0; b < 16; b = b+1)
                out[(15-b)*8 +: 8] = sbox(in[(15-b)*8 +: 8]);
            sub_bytes = out;
        end
    endfunction

    // -------------------------------------------------------------------------
    // ShiftRows
    // Byte layout (big-endian 128-bit): byte_i = bits[(15-i)*8 +: 8]
    //
    // AES column-major state (byte index):
    //   col0      col1      col2      col3
    //   row0:  0   4   8  12
    //   row1:  1   5   9  13
    //   row2:  2   6  10  14
    //   row3:  3   7  11  15
    //
    // ShiftRows shifts row r left by r positions:
    //   row0 (r=0): [0, 4, 8,12] -> [0, 4, 8,12]  (no shift)
    //   row1 (r=1): [1, 5, 9,13] -> [5, 9,13, 1]
    //   row2 (r=2): [2, 6,10,14] -> [10,14, 2, 6]
    //   row3 (r=3): [3, 7,11,15] -> [15, 3, 7,11]
    //
    // Output byte_i comes from input byte_mapping[i]:
    //   out_byte[ 0] = in_byte[ 0]   out_byte[ 1] = in_byte[ 5]
    //   out_byte[ 2] = in_byte[10]   out_byte[ 3] = in_byte[15]
    //   out_byte[ 4] = in_byte[ 4]   out_byte[ 5] = in_byte[ 9]
    //   out_byte[ 6] = in_byte[14]   out_byte[ 7] = in_byte[ 3]
    //   out_byte[ 8] = in_byte[ 8]   out_byte[ 9] = in_byte[13]
    //   out_byte[10] = in_byte[ 2]   out_byte[11] = in_byte[ 7]
    //   out_byte[12] = in_byte[12]   out_byte[13] = in_byte[ 1]
    //   out_byte[14] = in_byte[ 6]   out_byte[15] = in_byte[11]
    // -------------------------------------------------------------------------
    function [127:0] shift_rows;
        input [127:0] in;
        reg [7:0] s [0:15];
        integer j;
        reg [127:0] out;
        begin
            for (j = 0; j < 16; j = j+1)
                s[j] = in[(15-j)*8 +: 8];
            out[127:120] = s[ 0];  out[119:112] = s[ 5];
            out[111:104] = s[10];  out[103: 96] = s[15];
            out[ 95: 88] = s[ 4];  out[ 87: 80] = s[ 9];
            out[ 79: 72] = s[14];  out[ 71: 64] = s[ 3];
            out[ 63: 56] = s[ 8];  out[ 55: 48] = s[13];
            out[ 47: 40] = s[ 2];  out[ 39: 32] = s[ 7];
            out[ 31: 24] = s[12];  out[ 23: 16] = s[ 1];
            out[ 15:  8] = s[ 6];  out[  7:  0] = s[11];
            shift_rows = out;
        end
    endfunction

    // -------------------------------------------------------------------------
    // MixColumns
    // Column k: bytes 4k, 4k+1, 4k+2, 4k+3 = bits[(127-32k):(96-32k)]
    //   a0 = bits[127-32k : 120-32k]   (top byte of column)
    //   a1 = bits[119-32k : 112-32k]
    //   a2 = bits[111-32k : 104-32k]
    //   a3 = bits[103-32k :  96-32k]
    // -------------------------------------------------------------------------
    function [127:0] mix_columns;
        input [127:0] in;
        reg [7:0] a0,a1,a2,a3;
        reg [127:0] out;
        integer col;
        begin
            out = 128'd0;
            for (col = 0; col < 4; col = col+1) begin
                a0 = in[127-col*32 -: 8];
                a1 = in[119-col*32 -: 8];
                a2 = in[111-col*32 -: 8];
                a3 = in[103-col*32 -: 8];
                out[127-col*32 -: 8] = gf2(a0) ^ gf3(a1) ^ a2       ^ a3;
                out[119-col*32 -: 8] = a0       ^ gf2(a1) ^ gf3(a2)  ^ a3;
                out[111-col*32 -: 8] = a0       ^ a1      ^ gf2(a2)  ^ gf3(a3);
                out[103-col*32 -: 8] = gf3(a0)  ^ a1      ^ a2       ^ gf2(a3);
            end
            mix_columns = out;
        end
    endfunction

    // AddRoundKey
    function [127:0] add_round_key;
        input [127:0] s, rk;
        begin add_round_key = s ^ rk; end
    endfunction

    // -------------------------------------------------------------------------
    // Key Expansion — one AES-128 key schedule step
    // w0..w3 = four 32-bit words of prev_key (w0 = bits[127:96])
    // new_w0 = w0 ^ SubWord(RotWord(w3)) ^ Rcon
    // new_w1 = w1 ^ new_w0
    // new_w2 = w2 ^ new_w1
    // new_w3 = w3 ^ new_w2
    // -------------------------------------------------------------------------
    function [127:0] key_expand;
        input [127:0] prev_key;
        input [7:0]   rcon;
        reg [31:0] w0,w1,w2,w3,tmp;
        begin
            w0  = prev_key[127:96];
            w1  = prev_key[ 95:64];
            w2  = prev_key[ 63:32];
            w3  = prev_key[ 31: 0];
            // RotWord(w3) = {w3[23:0], w3[31:24]} then SubWord, then XOR Rcon
            tmp = {sbox(w3[23:16]), sbox(w3[15:8]), sbox(w3[7:0]), sbox(w3[31:24])};
            tmp[31:24] = tmp[31:24] ^ rcon;
            w0  = w0 ^ tmp;
            w1  = w1 ^ w0;
            w2  = w2 ^ w1;
            w3  = w3 ^ w2;
            key_expand = {w0, w1, w2, w3};
        end
    endfunction

    // GF(2^8) xtime (multiply by 2)
    function [7:0] gf2;
        input [7:0] a;
        begin gf2 = a[7] ? ({a[6:0],1'b0} ^ 8'h1b) : {a[6:0],1'b0}; end
    endfunction

    // GF(2^8) multiply by 3 = xtime(a) ^ a
    function [7:0] gf3;
        input [7:0] a;
        begin gf3 = gf2(a) ^ a; end
    endfunction

    // -------------------------------------------------------------------------
    // AES S-Box (FIPS-197)
    // -------------------------------------------------------------------------
    function [7:0] sbox;
        input [7:0] in;
        reg [7:0] lut [0:255];
        begin
            lut[8'h00]=8'h63; lut[8'h01]=8'h7c; lut[8'h02]=8'h77; lut[8'h03]=8'h7b;
            lut[8'h04]=8'hf2; lut[8'h05]=8'h6b; lut[8'h06]=8'h6f; lut[8'h07]=8'hc5;
            lut[8'h08]=8'h30; lut[8'h09]=8'h01; lut[8'h0a]=8'h67; lut[8'h0b]=8'h2b;
            lut[8'h0c]=8'hfe; lut[8'h0d]=8'hd7; lut[8'h0e]=8'hab; lut[8'h0f]=8'h76;
            lut[8'h10]=8'hca; lut[8'h11]=8'h82; lut[8'h12]=8'hc9; lut[8'h13]=8'h7d;
            lut[8'h14]=8'hfa; lut[8'h15]=8'h59; lut[8'h16]=8'h47; lut[8'h17]=8'hf0;
            lut[8'h18]=8'had; lut[8'h19]=8'hd4; lut[8'h1a]=8'ha2; lut[8'h1b]=8'haf;
            lut[8'h1c]=8'h9c; lut[8'h1d]=8'ha4; lut[8'h1e]=8'h72; lut[8'h1f]=8'hc0;
            lut[8'h20]=8'hb7; lut[8'h21]=8'hfd; lut[8'h22]=8'h93; lut[8'h23]=8'h26;
            lut[8'h24]=8'h36; lut[8'h25]=8'h3f; lut[8'h26]=8'hf7; lut[8'h27]=8'hcc;
            lut[8'h28]=8'h34; lut[8'h29]=8'ha5; lut[8'h2a]=8'he5; lut[8'h2b]=8'hf1;
            lut[8'h2c]=8'h71; lut[8'h2d]=8'hd8; lut[8'h2e]=8'h31; lut[8'h2f]=8'h15;
            lut[8'h30]=8'h04; lut[8'h31]=8'hc7; lut[8'h32]=8'h23; lut[8'h33]=8'hc3;
            lut[8'h34]=8'h18; lut[8'h35]=8'h96; lut[8'h36]=8'h05; lut[8'h37]=8'h9a;
            lut[8'h38]=8'h07; lut[8'h39]=8'h12; lut[8'h3a]=8'h80; lut[8'h3b]=8'he2;
            lut[8'h3c]=8'heb; lut[8'h3d]=8'h27; lut[8'h3e]=8'hb2; lut[8'h3f]=8'h75;
            lut[8'h40]=8'h09; lut[8'h41]=8'h83; lut[8'h42]=8'h2c; lut[8'h43]=8'h1a;
            lut[8'h44]=8'h1b; lut[8'h45]=8'h6e; lut[8'h46]=8'h5a; lut[8'h47]=8'ha0;
            lut[8'h48]=8'h52; lut[8'h49]=8'h3b; lut[8'h4a]=8'hd6; lut[8'h4b]=8'hb3;
            lut[8'h4c]=8'h29; lut[8'h4d]=8'he3; lut[8'h4e]=8'h2f; lut[8'h4f]=8'h84;
            lut[8'h50]=8'h53; lut[8'h51]=8'hd1; lut[8'h52]=8'h00; lut[8'h53]=8'hed;
            lut[8'h54]=8'h20; lut[8'h55]=8'hfc; lut[8'h56]=8'hb1; lut[8'h57]=8'h5b;
            lut[8'h58]=8'h6a; lut[8'h59]=8'hcb; lut[8'h5a]=8'hbe; lut[8'h5b]=8'h39;
            lut[8'h5c]=8'h4a; lut[8'h5d]=8'h4c; lut[8'h5e]=8'h58; lut[8'h5f]=8'hcf;
            lut[8'h60]=8'hd0; lut[8'h61]=8'hef; lut[8'h62]=8'haa; lut[8'h63]=8'hfb;
            lut[8'h64]=8'h43; lut[8'h65]=8'h4d; lut[8'h66]=8'h33; lut[8'h67]=8'h85;
            lut[8'h68]=8'h45; lut[8'h69]=8'hf9; lut[8'h6a]=8'h02; lut[8'h6b]=8'h7f;
            lut[8'h6c]=8'h50; lut[8'h6d]=8'h3c; lut[8'h6e]=8'h9f; lut[8'h6f]=8'ha8;
            lut[8'h70]=8'h51; lut[8'h71]=8'ha3; lut[8'h72]=8'h40; lut[8'h73]=8'h8f;
            lut[8'h74]=8'h92; lut[8'h75]=8'h9d; lut[8'h76]=8'h38; lut[8'h77]=8'hf5;
            lut[8'h78]=8'hbc; lut[8'h79]=8'hb6; lut[8'h7a]=8'hda; lut[8'h7b]=8'h21;
            lut[8'h7c]=8'h10; lut[8'h7d]=8'hff; lut[8'h7e]=8'hf3; lut[8'h7f]=8'hd2;
            lut[8'h80]=8'hcd; lut[8'h81]=8'h0c; lut[8'h82]=8'h13; lut[8'h83]=8'hec;
            lut[8'h84]=8'h5f; lut[8'h85]=8'h97; lut[8'h86]=8'h44; lut[8'h87]=8'h17;
            lut[8'h88]=8'hc4; lut[8'h89]=8'ha7; lut[8'h8a]=8'h7e; lut[8'h8b]=8'h3d;
            lut[8'h8c]=8'h64; lut[8'h8d]=8'h5d; lut[8'h8e]=8'h19; lut[8'h8f]=8'h73;
            lut[8'h90]=8'h60; lut[8'h91]=8'h81; lut[8'h92]=8'h4f; lut[8'h93]=8'hdc;
            lut[8'h94]=8'h22; lut[8'h95]=8'h2a; lut[8'h96]=8'h90; lut[8'h97]=8'h88;
            lut[8'h98]=8'h46; lut[8'h99]=8'hee; lut[8'h9a]=8'hb8; lut[8'h9b]=8'h14;
            lut[8'h9c]=8'hde; lut[8'h9d]=8'h5e; lut[8'h9e]=8'h0b; lut[8'h9f]=8'hdb;
            lut[8'ha0]=8'he0; lut[8'ha1]=8'h32; lut[8'ha2]=8'h3a; lut[8'ha3]=8'h0a;
            lut[8'ha4]=8'h49; lut[8'ha5]=8'h06; lut[8'ha6]=8'h24; lut[8'ha7]=8'h5c;
            lut[8'ha8]=8'hc2; lut[8'ha9]=8'hd3; lut[8'haa]=8'hac; lut[8'hab]=8'h62;
            lut[8'hac]=8'h91; lut[8'had]=8'h95; lut[8'hae]=8'he4; lut[8'haf]=8'h79;
            lut[8'hb0]=8'he7; lut[8'hb1]=8'hc8; lut[8'hb2]=8'h37; lut[8'hb3]=8'h6d;
            lut[8'hb4]=8'h8d; lut[8'hb5]=8'hd5; lut[8'hb6]=8'h4e; lut[8'hb7]=8'ha9;
            lut[8'hb8]=8'h6c; lut[8'hb9]=8'h56; lut[8'hba]=8'hf4; lut[8'hbb]=8'hea;
            lut[8'hbc]=8'h65; lut[8'hbd]=8'h7a; lut[8'hbe]=8'hae; lut[8'hbf]=8'h08;
            lut[8'hc0]=8'hba; lut[8'hc1]=8'h78; lut[8'hc2]=8'h25; lut[8'hc3]=8'h2e;
            lut[8'hc4]=8'h1c; lut[8'hc5]=8'ha6; lut[8'hc6]=8'hb4; lut[8'hc7]=8'hc6;
            lut[8'hc8]=8'he8; lut[8'hc9]=8'hdd; lut[8'hca]=8'h74; lut[8'hcb]=8'h1f;
            lut[8'hcc]=8'h4b; lut[8'hcd]=8'hbd; lut[8'hce]=8'h8b; lut[8'hcf]=8'h8a;
            lut[8'hd0]=8'h70; lut[8'hd1]=8'h3e; lut[8'hd2]=8'hb5; lut[8'hd3]=8'h66;
            lut[8'hd4]=8'h48; lut[8'hd5]=8'h03; lut[8'hd6]=8'hf6; lut[8'hd7]=8'h0e;
            lut[8'hd8]=8'h61; lut[8'hd9]=8'h35; lut[8'hda]=8'h57; lut[8'hdb]=8'hb9;
            lut[8'hdc]=8'h86; lut[8'hdd]=8'hc1; lut[8'hde]=8'h1d; lut[8'hdf]=8'h9e;
            lut[8'he0]=8'he1; lut[8'he1]=8'hf8; lut[8'he2]=8'h98; lut[8'he3]=8'h11;
            lut[8'he4]=8'h69; lut[8'he5]=8'hd9; lut[8'he6]=8'h8e; lut[8'he7]=8'h94;
            lut[8'he8]=8'h9b; lut[8'he9]=8'h1e; lut[8'hea]=8'h87; lut[8'heb]=8'he9;
            lut[8'hec]=8'hce; lut[8'hed]=8'h55; lut[8'hee]=8'h28; lut[8'hef]=8'hdf;
            lut[8'hf0]=8'h8c; lut[8'hf1]=8'ha1; lut[8'hf2]=8'h89; lut[8'hf3]=8'h0d;
            lut[8'hf4]=8'hbf; lut[8'hf5]=8'he6; lut[8'hf6]=8'h42; lut[8'hf7]=8'h68;
            lut[8'hf8]=8'h41; lut[8'hf9]=8'h99; lut[8'hfa]=8'h2d; lut[8'hfb]=8'h0f;
            lut[8'hfc]=8'hb0; lut[8'hfd]=8'h54; lut[8'hfe]=8'hbb; lut[8'hff]=8'h16;
            sbox = lut[in];
        end
    endfunction

endmodule
