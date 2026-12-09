-- Unified instruction+data BRAM for the PULSAR-V SoC prototype top.
-- Two independent synchronous OBI-slave ports onto one memory array (true
-- dual-port BRAM, inferable): port A serves the CV32E40S instruction OBI bus
-- (read-only in practice, write path present but unused), port B serves the
-- "RAM" leg of the CPU's data-bus obi_decoder. One word (32-bit) per address;
-- byte addresses are word-aligned by the caller (addr(1 downto 0) ignored).
--
-- Matches the "simplest first cut: unified I/D BRAM" choice --
-- a real board build may split this into separate I/D memories later; that is
-- a board-day sizing/timing decision, not a functional one.
--
-- Built from four dp_byte_ram lanes (see that file for why: a fused
-- we/byte-enable expression inside the process defeated Vivado's RAM
-- inference, "Synth 8-2914 Unsupported RAM template", even split by byte).
-- The lane RAMs stay the plain textbook template; the OBI req/gnt/rvalid
-- handshake and the we&be byte-enable combination live here as ordinary
-- combinational glue around them.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity unified_bram is
  generic (
    DEPTH_WORDS : natural := 16384;  -- 64 KiB
    -- firmware image preloaded into the BRAM at bitstream build time
    -- (firmware/pulsarv_hw.mem, produced by firmware/tools/bin2mem.py)
    INIT_FILE   : string  := ""
  );
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- Port A: instruction OBI (read-only use, write plumbed for generality)
    a_req_i    : in  std_logic;
    a_gnt_o    : out std_logic;
    a_addr_i   : in  std_logic_vector(31 downto 0);
    a_we_i     : in  std_logic;
    a_be_i     : in  std_logic_vector(3 downto 0);
    a_wdata_i  : in  std_logic_vector(31 downto 0);
    a_rvalid_o : out std_logic;
    a_rdata_o  : out std_logic_vector(31 downto 0);
    a_err_o    : out std_logic;

    -- Port B: data OBI (the obi_decoder's RAM leg)
    b_req_i    : in  std_logic;
    b_gnt_o    : out std_logic;
    b_addr_i   : in  std_logic_vector(31 downto 0);
    b_we_i     : in  std_logic;
    b_be_i     : in  std_logic_vector(3 downto 0);
    b_wdata_i  : in  std_logic_vector(31 downto 0);
    b_rvalid_o : out std_logic;
    b_rdata_o  : out std_logic_vector(31 downto 0);
    b_err_o    : out std_logic
  );
end entity;

architecture rtl of unified_bram is
  function widx(a : std_logic_vector(31 downto 0)) return natural is
  begin
    return to_integer(unsigned(a(31 downto 2))) mod DEPTH_WORDS;
  end function;

  signal a_idx, b_idx : natural range 0 to DEPTH_WORDS-1;
  signal a_we_byte, b_we_byte : std_logic_vector(3 downto 0);
  signal a_dout, b_dout : std_logic_vector(31 downto 0);
begin

  a_gnt_o <= a_req_i;
  b_gnt_o <= b_req_i;
  a_err_o <= '0';
  b_err_o <= '0';

  a_idx <= widx(a_addr_i);
  b_idx <= widx(b_addr_i);
  a_we_byte <= a_be_i and (3 downto 0 => (a_req_i and a_we_i));
  b_we_byte <= b_be_i and (3 downto 0 => (b_req_i and b_we_i));

  a_rdata_o <= a_dout;
  b_rdata_o <= b_dout;

  gen_lanes : for k in 0 to 3 generate
    u_lane : entity work.dp_byte_ram
      generic map (DEPTH_WORDS => DEPTH_WORDS, INIT_FILE => INIT_FILE, LANE => k)
      port map (
        clk    => ACLK,
        a_we   => a_we_byte(k), a_addr => a_idx,
        a_din  => a_wdata_i(8*k+7 downto 8*k), a_dout => a_dout(8*k+7 downto 8*k),
        b_we   => b_we_byte(k), b_addr => b_idx,
        b_din  => b_wdata_i(8*k+7 downto 8*k), b_dout => b_dout(8*k+7 downto 8*k)
      );
  end generate;

  process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        a_rvalid_o <= '0'; b_rvalid_o <= '0';
      else
        a_rvalid_o <= a_req_i;
        b_rvalid_o <= b_req_i;
      end if;
    end if;
  end process;

end architecture;
