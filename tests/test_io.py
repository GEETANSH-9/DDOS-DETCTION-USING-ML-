from ddos_detection import io


def test_source_name_strips_sample_and_compression():
    assert io.source_name("x/TFTP.sample.csv.xz") == "TFTP.csv"
    assert io.source_name("Syn.csv") == "Syn.csv"


def test_read_day_loads_all_eleven_files(day1):
    assert day1["source_file"].nunique() == 11
    assert len(day1) == 432
    assert day1["ts"].notna().all()
    assert set(day1["attack_family"]) == {"BENIGN", "DNS", "LDAP", "MSSQL", "NTP", "NetBIOS", "SNMP", "SSDP",
                                          "UDP", "SYN", "TFTP", "UDP-lag", "WebDDoS"}
    assert (day1["is_attack"] == (day1["Label"] != "BENIGN")).all()
    assert not any(c != c.strip() for c in day1.columns)
