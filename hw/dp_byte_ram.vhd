-- True dual-port, single-byte-wide RAM. Deliberately the plain textbook
-- template (UG901 "True Dual-Port RAM, Single Clock"): unconditional
-- registered read each cycle, write iff we='1', nothing else in the process.
-- unified_bram.vhd and slot_dpram.vhd each instantiate four of these (one per
-- byte lane) to build a 32-bit byte-write-enabled dual-port memory -- the
-- byte-enable AND logic lives outside, in ordinary combinational signal
-- assignments, so this entity's own body stays exactly the recognized
-- inference shape (a fused enable/mask expression inside the process was
-- what made Vivado reject the earlier single-array version with "Synth
-- 8-2914 Unsupported RAM template").

library ieee;
use ieee.std_logic_1164.all;
use std.textio.all;

entity dp_byte_ram is
  generic (
    DEPTH_WORDS : natural := 16384;
    -- Optional BRAM preload. INIT_FILE is a text file of 32-bit words, one
    -- 8-digit hex word per line (firmware/tools/bin2mem.py emits exactly
    -- that); this lane keeps byte LANE of each word. Empty string = start
    -- zeroed. This is how the firmware ships inside the bitstream -- there
    -- is no separate payload load on this board.
    INIT_FILE   : string  := "";
    LANE        : natural := 0
  );
  port (
    clk : in std_logic;

    a_we   : in  std_logic;
    a_addr : in  natural range 0 to DEPTH_WORDS-1;
    a_din  : in  std_logic_vector(7 downto 0);
    a_dout : out std_logic_vector(7 downto 0);

    b_we   : in  std_logic;
    b_addr : in  natural range 0 to DEPTH_WORDS-1;
    b_din  : in  std_logic_vector(7 downto 0);
    b_dout : out std_logic_vector(7 downto 0)
  );
end entity;

architecture rtl of dp_byte_ram is
  type ram_type is array (0 to DEPTH_WORDS-1) of std_logic_vector(7 downto 0);

  -- Reads the word-per-line hex image and slices out this lane's byte.
  -- Short files are fine: whatever the image does not cover stays zero.
  impure function init_from_file(fname : string) return ram_type is
    file     f      : text;
    variable status : file_open_status;
    variable l      : line;
    variable word   : std_logic_vector(31 downto 0);
    variable r      : ram_type := (others => (others => '0'));
  begin
    if fname = "" then
      return r;
    end if;
    file_open(status, f, fname, read_mode);
    if status /= open_ok then
      report "dp_byte_ram: cannot open INIT_FILE '" & fname & "'"
        severity warning;
      return r;
    end if;
    for i in 0 to DEPTH_WORDS-1 loop
      exit when endfile(f);
      readline(f, l);
      hread(l, word);
      r(i) := word(8*LANE+7 downto 8*LANE);
    end loop;
    file_close(f);
    return r;
  end function;

  shared variable RAM : ram_type := init_from_file(INIT_FILE);
begin

  porta : process(clk)
  begin
    if rising_edge(clk) then
      if a_we = '1' then
        RAM(a_addr) := a_din;
      end if;
      a_dout <= RAM(a_addr);
    end if;
  end process;

  portb : process(clk)
  begin
    if rising_edge(clk) then
      if b_we = '1' then
        RAM(b_addr) := b_din;
      end if;
      b_dout <= RAM(b_addr);
    end if;
  end process;

end architecture;
