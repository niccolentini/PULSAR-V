-- End-to-end enforcement TB: DMA master -> iopu_axi_guard -> behavioral memory,
-- with an IOPU configured to make one region DMA-read-only.
--   allowed write (unlisted addr) -> reaches memory, BRESP=OKAY
--   denied  write (protected addr) -> never reaches memory, BRESP=DECERR

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity tb_iopu_guard is
end entity;

architecture sim of tb_iopu_guard is
  constant T : time := 10 ns;
  signal ACLK : std_logic := '0';
  signal ARESETN : std_logic := '0';

  -- IOPU AXI-Lite config
  signal c_AWADDR : std_logic_vector(7 downto 0) := (others=>'0');
  signal c_AWVALID, c_AWREADY : std_logic := '0';
  signal c_WDATA : std_logic_vector(31 downto 0) := (others=>'0');
  signal c_WSTRB : std_logic_vector(3 downto 0) := "1111";
  signal c_WVALID, c_WREADY : std_logic := '0';
  signal c_BRESP : std_logic_vector(1 downto 0);
  signal c_BVALID : std_logic; signal c_BREADY : std_logic := '0';
  signal c_ARADDR : std_logic_vector(7 downto 0) := (others=>'0');
  signal c_ARVALID, c_ARREADY : std_logic := '0';
  signal c_RDATA : std_logic_vector(31 downto 0);
  signal c_RRESP : std_logic_vector(1 downto 0);
  signal c_RVALID : std_logic; signal c_RREADY : std_logic := '0';

  -- IOPU check port <-> guard
  signal chk_addr : std_logic_vector(31 downto 0);
  signal chk_we, chk_valid, chk_allow : std_logic;

  -- master (M) port of the guard, driven by the TB
  signal m_awaddr : std_logic_vector(31 downto 0) := (others=>'0');
  signal m_awid   : std_logic_vector(3 downto 0) := (others=>'0');
  signal m_awlen  : std_logic_vector(7 downto 0) := (others=>'0');
  signal m_awvalid, m_awready : std_logic := '0';
  signal m_wdata  : std_logic_vector(31 downto 0) := (others=>'0');
  signal m_wstrb  : std_logic_vector(3 downto 0) := "1111";
  signal m_wlast, m_wvalid, m_wready : std_logic := '0';
  signal m_bid    : std_logic_vector(3 downto 0);
  signal m_bresp  : std_logic_vector(1 downto 0);
  signal m_bvalid : std_logic; signal m_bready : std_logic := '0';

  -- memory (S) port of the guard
  signal s_awaddr : std_logic_vector(31 downto 0);
  signal s_awid   : std_logic_vector(3 downto 0);
  signal s_awlen  : std_logic_vector(7 downto 0);
  signal s_awvalid, s_awready : std_logic := '0';
  signal s_wdata  : std_logic_vector(31 downto 0);
  signal s_wstrb  : std_logic_vector(3 downto 0);
  signal s_wlast, s_wvalid, s_wready : std_logic := '0';
  signal s_bid    : std_logic_vector(3 downto 0) := (others=>'0');
  signal s_bresp  : std_logic_vector(1 downto 0) := "00";
  signal s_bvalid : std_logic := '0'; signal s_bready : std_logic;

  -- behavioral memory observation
  signal mem_wr_count : integer := 0;
  signal mem_last_addr : std_logic_vector(31 downto 0) := (others=>'0');
  signal mem_last_data : std_logic_vector(31 downto 0) := (others=>'0');

  constant RESP_OKAY   : std_logic_vector(1 downto 0) := "00";
  constant RESP_DECERR : std_logic_vector(1 downto 0) := "11";
  signal errors : integer := 0;
begin
  ACLK <= not ACLK after T/2;

  u_iopu : entity work.iopu
    generic map (NREGIONS => 4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      S_AWADDR=>c_AWADDR, S_AWVALID=>c_AWVALID, S_AWREADY=>c_AWREADY,
      S_WDATA=>c_WDATA, S_WSTRB=>c_WSTRB, S_WVALID=>c_WVALID, S_WREADY=>c_WREADY,
      S_BRESP=>c_BRESP, S_BVALID=>c_BVALID, S_BREADY=>c_BREADY,
      S_ARADDR=>c_ARADDR, S_ARVALID=>c_ARVALID, S_ARREADY=>c_ARREADY,
      S_RDATA=>c_RDATA, S_RRESP=>c_RRESP, S_RVALID=>c_RVALID, S_RREADY=>c_RREADY,
      CHK_VALID=>chk_valid, CHK_ADDR=>chk_addr, CHK_WE=>chk_we, CHK_ALLOW=>chk_allow
    );

  u_guard : entity work.iopu_axi_guard
    generic map (ADDR_WIDTH=>32, DATA_WIDTH=>32, ID_WIDTH=>4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      M_AWADDR=>m_awaddr, M_AWID=>m_awid, M_AWLEN=>m_awlen,
      M_AWVALID=>m_awvalid, M_AWREADY=>m_awready,
      M_WDATA=>m_wdata, M_WSTRB=>m_wstrb, M_WLAST=>m_wlast,
      M_WVALID=>m_wvalid, M_WREADY=>m_wready,
      M_BID=>m_bid, M_BRESP=>m_bresp, M_BVALID=>m_bvalid, M_BREADY=>m_bready,
      S_AWADDR=>s_awaddr, S_AWID=>s_awid, S_AWLEN=>s_awlen,
      S_AWVALID=>s_awvalid, S_AWREADY=>s_awready,
      S_WDATA=>s_wdata, S_WSTRB=>s_wstrb, S_WLAST=>s_wlast,
      S_WVALID=>s_wvalid, S_WREADY=>s_wready,
      S_BID=>s_bid, S_BRESP=>s_bresp, S_BVALID=>s_bvalid, S_BREADY=>s_bready,
      CHK_ADDR=>chk_addr, CHK_WE=>chk_we, CHK_VALID=>chk_valid, CHK_ALLOW=>chk_allow
    );

  -- behavioral AXI memory (write side only)
  mem : process(ACLK)
    type st is (MW_IDLE, MW_DATA, MW_RESP);
    variable state : st := MW_IDLE;
    variable id : std_logic_vector(3 downto 0) := (others=>'0');
    variable addr : std_logic_vector(31 downto 0) := (others=>'0');
  begin
    if rising_edge(ACLK) then
      if ARESETN='0' then
        state := MW_IDLE; s_awready<='0'; s_wready<='0'; s_bvalid<='0';
        mem_wr_count<=0;
      else
        case state is
          when MW_IDLE =>
            s_bvalid<='0'; s_awready<='1'; s_wready<='0';
            if s_awvalid='1' and s_awready='1' then
              id := s_awid; addr := s_awaddr;
              s_awready<='0'; s_wready<='1'; state:=MW_DATA;
            end if;
          when MW_DATA =>
            if s_wvalid='1' and s_wready='1' then
              mem_last_addr<=addr; mem_last_data<=s_wdata;
              if s_wlast='1' then
                mem_wr_count<=mem_wr_count+1;
                s_wready<='0'; s_bid<=id; s_bresp<=RESP_OKAY;
                s_bvalid<='1'; state:=MW_RESP;
              end if;
            end if;
          when MW_RESP =>
            if s_bready='1' then s_bvalid<='0'; state:=MW_IDLE; end if;
        end case;
      end if;
    end if;
  end process;

  stim : process
    procedure cfg_write(addr : std_logic_vector(7 downto 0);
                        data : std_logic_vector(31 downto 0)) is
    begin
      c_AWADDR<=addr; c_WDATA<=data; c_AWVALID<='1'; c_WVALID<='1';
      loop wait until rising_edge(ACLK); exit when c_AWREADY='1' and c_WREADY='1'; end loop;
      c_AWVALID<='0'; c_WVALID<='0'; c_BREADY<='1';
      loop wait until rising_edge(ACLK); exit when c_BVALID='1'; end loop;
      c_BREADY<='0';
    end procedure;

    procedure master_write(addr : std_logic_vector(31 downto 0);
                           expect : std_logic_vector(1 downto 0); msg : string) is
      variable aw_done, w_done : boolean := false;
    begin
      aw_done:=false; w_done:=false;
      m_awaddr<=addr; m_awid<=x"3"; m_awlen<=x"00"; m_awvalid<='1';
      m_wdata<=x"deadbeef"; m_wstrb<=(others=>'1'); m_wlast<='1'; m_wvalid<='1';
      m_bready<='1';
      loop
        wait until rising_edge(ACLK);
        if m_awready='1' then aw_done:=true; m_awvalid<='0'; end if;
        if m_wready='1'  then w_done:=true;  m_wvalid<='0';  end if;
        exit when aw_done and w_done;
      end loop;
      loop wait until rising_edge(ACLK); exit when m_bvalid='1'; end loop;
      if m_bresp /= expect then
        report "FAIL: "&msg&" bresp="&integer'image(to_integer(unsigned(m_bresp)))
               severity error;
        errors<=errors+1;
      else
        report "ok  : "&msg severity note;
      end if;
      m_bready<='0';
    end procedure;

    procedure master_burst(addr : std_logic_vector(31 downto 0); nbeats : integer;
                           expect : std_logic_vector(1 downto 0); msg : string) is
    begin
      m_bready<='1';
      -- address phase (AWLEN = nbeats-1)
      m_awaddr<=addr; m_awid<=x"5"; m_awlen<=std_logic_vector(to_unsigned(nbeats-1,8));
      m_awvalid<='1';
      loop wait until rising_edge(ACLK); exit when m_awready='1'; end loop;
      m_awvalid<='0';
      -- data beats
      for i in 1 to nbeats loop
        m_wdata<=std_logic_vector(to_unsigned(16#A0#+i,32));
        m_wstrb<=(others=>'1');
        if i=nbeats then m_wlast<='1'; else m_wlast<='0'; end if;
        m_wvalid<='1';
        loop wait until rising_edge(ACLK); exit when m_wready='1'; end loop;
        m_wvalid<='0';
      end loop;
      -- response
      loop wait until rising_edge(ACLK); exit when m_bvalid='1'; end loop;
      if m_bresp /= expect then
        report "FAIL: "&msg&" bresp="&integer'image(to_integer(unsigned(m_bresp)))
               severity error; errors<=errors+1;
      else report "ok  : "&msg severity note; end if;
      m_bready<='0';
    end procedure;

    variable cnt_before : integer;
  begin
    ARESETN<='0'; wait for 4*T; ARESETN<='1';
    wait until rising_edge(ACLK);

    -- IOPU: region0 = [0x10000000,4KiB) DMA read-only; enable
    cfg_write(x"10", x"10000000");   -- BASE
    cfg_write(x"14", x"00000FFF");   -- MASK
    cfg_write(x"18", x"00000001");   -- PERM = DMA_R
    cfg_write(x"00", x"00000001");   -- CTRL enable

    -- allowed write to an unlisted address -> reaches memory, OKAY
    cnt_before := mem_wr_count;
    master_write(x"20000000", RESP_OKAY, "allowed DMA write -> OKAY + reaches memory");
    wait until rising_edge(ACLK);
    if mem_wr_count /= cnt_before+1 then
      report "FAIL: allowed write did not reach memory" severity error; errors<=errors+1;
    else report "ok  : memory write count incremented" severity note; end if;

    -- denied write to the protected region -> DECERR, memory untouched
    cnt_before := mem_wr_count;
    master_write(x"10000000", RESP_DECERR, "denied DMA write -> DECERR");
    wait until rising_edge(ACLK);
    if mem_wr_count /= cnt_before then
      report "FAIL: denied write reached memory!" severity error; errors<=errors+1;
    else report "ok  : denied write never reached memory" severity note; end if;

    -- allowed 4-beat burst to unlisted region -> OKAY, one transaction to memory
    cnt_before := mem_wr_count;
    master_burst(x"20000000", 4, RESP_OKAY, "allowed 4-beat burst -> OKAY");
    wait until rising_edge(ACLK);
    if mem_wr_count /= cnt_before+1 then
      report "FAIL: allowed burst did not complete" severity error; errors<=errors+1;
    else report "ok  : allowed burst reached memory" severity note; end if;

    -- denied 4-beat burst to protected region -> DECERR, all beats sunk, memory untouched
    cnt_before := mem_wr_count;
    master_burst(x"10000000", 4, RESP_DECERR, "denied 4-beat burst -> DECERR, all beats sunk");
    wait until rising_edge(ACLK);
    if mem_wr_count /= cnt_before then
      report "FAIL: denied burst reached memory!" severity error; errors<=errors+1;
    else report "ok  : denied burst never reached memory" severity note; end if;

    if errors=0 then report "ALL GUARD TESTS PASSED" severity note;
    else report "GUARD TESTS FAILED" severity failure; end if;
    wait;
  end process;
end architecture;
