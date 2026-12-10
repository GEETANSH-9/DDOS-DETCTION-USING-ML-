import pandas as pd

from ddos_detection import schema


def test_attack_family_maps_both_days_to_one_name():
    assert schema.attack_family("DrDoS_LDAP") == schema.attack_family("LDAP") == "LDAP"
    assert schema.attack_family("UDP-lag") == schema.attack_family("UDPLag") == "UDP-lag"
    assert schema.attack_family(" Syn ") == "SYN"
    assert schema.attack_family("BENIGN") == "BENIGN"
    assert schema.attack_family("SomethingNew") == "SomethingNew"


def test_feature_sets_are_disjoint_from_excluded_columns():
    excluded = (set(schema.IDENTIFIERS) | set(schema.HOST_STACK) | set(schema.CORRUPT_IN_CICFLOWMETER_V3)
                | set(schema.CONSTANT_IN_DAY1))
    assert len(schema.BEHAVIOURAL) == len(set(schema.BEHAVIOURAL)) == 59
    assert not excluded & set(schema.BEHAVIOURAL)
    assert len(schema.V1_23) == 23


def test_every_csv_column_is_classified(fixture_dir):
    header = pd.read_csv(next(fixture_dir.glob("*.csv")), nrows=0).columns.str.strip()
    known = (set(schema.IDENTIFIERS) | set(schema.HOST_STACK) | set(schema.CORRUPT_IN_CICFLOWMETER_V3)
             | set(schema.CONSTANT_IN_DAY1) | set(schema.BEHAVIOURAL) | {schema.LABEL})
    assert set(header) == known
