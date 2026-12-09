-- Checks that the firmware image really lands in the BRAM, correctly
-- reassembled from the four byte lanes. A lane-ordering or endianness slip
-- here would produce a scrambled instruction memory that only shows up as a
-- dead board after a ~1h bitstream build, so it is worth catching in ghdl.
--
-- Reads the first words of firmware/pulsarv_hw.mem through unified_bram's
-- instruction port and compares against the known head of start.S:
--   word0 = 0xf14022f3  csrr t0, mhartid
--   word1 = 0x02029c63  bnez t0, park
-- (Run `make -C firmware hw mem` first; the test skips if the image is absent
-- rather than failing, so a fresh checkout does not trip over it.)

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use std.textio.all;
use std.env.all;

entity tb_bram_init is
end entity;

architecture sim of tb_bram_init is
  constant T : time := 10 ns;
  constant MEM_FILE : string := "../firmware/pulsarv_hw.mem";

  signal ACLK : std_logic := '0';
  signal ARESETN : std_logic := '0';

  signal a_req, a_gnt, a_rvalid, a_err : std_logic := '0';
  signal a_addr, a_rdata : std_logic_vector(31 downto 0) := (others => '0');

  signal b_req, b_gnt, b_rvalid, b_err : std_logic := '0';
  signal b_addr, b_rdata : std_logic_vector(31 downto 0) := (others => '0');

  signal errors : integer := 0;
begin
  ACLK <= not ACLK after T/2;

  dut : entity work.unified_bram
    generic map (DEPTH_WORDS => 16384, INIT_FILE => MEM_FILE)
    port map (
      ACLK => ACLK, ARESETN => ARESETN,
      a_req_i => a_req, a_gnt_o => a_gnt, a_addr_i => a_addr,
      a_we_i => '0', a_be_i => "0000", a_wdata_i => (others => '0'),
      a_rvalid_o => a_rvalid, a_rdata_o => a_rdata, a_err_o => a_err,
      b_req_i => b_req, b_gnt_o => b_gnt, b_addr_i => b_addr,
      b_we_i => '0', b_be_i => "0000", b_wdata_i => (others => '0'),
      b_rvalid_o => b_rvalid, b_rdata_o => b_rdata, b_err_o => b_err
    );

  stim : process
    procedure ifetch(word_index : natural;
                     variable d : out std_logic_vector(31 downto 0)) is
    begin
      wait until rising_edge(ACLK);
      a_addr <= std_logic_vector(to_unsigned(word_index * 4, 32));
      a_req  <= '1';
      wait until rising_edge(ACLK) and a_gnt = '1';
      a_req <= '0';
      wait until rising_edge(ACLK) and a_rvalid = '1';
      d := a_rdata;
    end procedure;

    procedure check(cond : boolean; msg : string) is
    begin
      if not cond then
        report "FAIL: " & msg severity error; errors <= errors + 1;
      else
        report "PASS: " & msg severity note;
      end if;
    end procedure;

    file     probe   : text;
    variable fstatus : file_open_status;
    variable rd      : std_logic_vector(31 downto 0);
  begin
    file_open(fstatus, probe, MEM_FILE, read_mode);
    if fstatus /= open_ok then
      report "SKIP: " & MEM_FILE & " not built (run: make -C firmware hw mem)"
        severity note;
      std.env.stop;
    end if;
    file_close(probe);

    ARESETN <= '0';
    wait for 30 ns;
    wait until rising_edge(ACLK);
    ARESETN <= '1';

    ifetch(0, rd);
    check(rd = x"f14022f3", "BRAM word0 = csrr t0,mhartid (lanes reassembled)");

    ifetch(1, rd);
    check(rd = x"02029c63", "BRAM word1 = bnez t0,park");

    -- past the image: padding must read as zero, not garbage
    ifetch(16000, rd);
    check(rd = x"00000000", "BRAM tail beyond the image reads zero");

    wait for 20 ns;
    if errors = 0 then
      report "ALL BRAM INIT TESTS PASSED" severity note;
    else
      report integer'image(errors) & " BRAM INIT TEST(S) FAILED" severity error;
    end if;
    std.env.stop;
  end process;

end architecture;
