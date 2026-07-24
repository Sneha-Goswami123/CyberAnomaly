
import random
from copy import deepcopy
import pandas as pd


def _sample_rows(logs_df, n, seed=42):
    n = min(n, len(logs_df))
    return logs_df.sample(n=n, random_state=seed)


def inject_brute_force_attack(logs_df, num_attacks=100):
    attacks = []
    sampled = _sample_rows(logs_df, num_attacks, 1)

    for _, row in sampled.iterrows():
        for _ in range(random.randint(5, 12)):
            attack = deepcopy(row.to_dict())
            attack["auth_method"] = "Password"
            attack["command_sequence"] = "failed_login"
            attack["session_duration"] = random.randint(1, 5)
            attack["label"] = "Attack"
            attack["attack_type"] = "Brute Force"
            attacks.append(attack)

    return attacks


def inject_impossible_travel_attack(logs_df, num_attacks=100):
    attacks = []
    locations = ["London", "Singapore", "New York"]
    sampled = _sample_rows(logs_df, num_attacks, 2)

    for _, row in sampled.iterrows():
        attack = deepcopy(row.to_dict())
        attack["geo_location"] = random.choice(locations)
        attack["label"] = "Attack"
        attack["attack_type"] = "Impossible Travel"
        attacks.append(attack)

    return attacks


def inject_credential_stuffing_attack(logs_df, num_attacks=100):
    attacks = []
    sampled = _sample_rows(logs_df, num_attacks, 3)
    attacker_ip = "203.0.113.50"

    for _, row in sampled.iterrows():
        attack = deepcopy(row.to_dict())
        attack["source_ip"] = attacker_ip
        attack["command_sequence"] = "failed_login"
        attack["label"] = "Attack"
        attack["attack_type"] = "Credential Stuffing"
        attacks.append(attack)

    return attacks


def inject_device_spoofing_attack(logs_df, num_attacks=100):
    attacks = []
    sampled = _sample_rows(logs_df, num_attacks, 4)

    for _, row in sampled.iterrows():
        attack = deepcopy(row.to_dict())
        attack["device_fingerprint"] = f"spoof-{random.randint(100000,999999)}"
        attack["label"] = "Attack"
        attack["attack_type"] = "Device Spoofing"
        attacks.append(attack)

    return attacks


def inject_lateral_movement_attack(logs_df, num_attacks=100):
    attacks = []
    resources = ["IAM", "Database", "Finance Server", "Servers"]
    sampled = _sample_rows(logs_df, num_attacks, 5)

    for _, row in sampled.iterrows():
        attack = deepcopy(row.to_dict())
        attack["resource_accessed"] = random.choice(resources)
        attack["label"] = "Attack"
        attack["attack_type"] = "Lateral Movement"
        attacks.append(attack)

    return attacks


def inject_insider_drift_attack(logs_df, num_attacks=100):
    attacks = []
    sampled = _sample_rows(logs_df, num_attacks, 6)

    for _, row in sampled.iterrows():
        attack = deepcopy(row.to_dict())
        attack["session_duration"] = random.randint(300, 600)
        attack["label"] = "Attack"
        attack["attack_type"] = "Insider Drift"
        attacks.append(attack)

    return attacks


def inject_low_and_slow_exfiltration_attack(logs_df, num_attacks=100):
    attacks = []
    sampled = _sample_rows(logs_df, num_attacks, 7)

    for _, row in sampled.iterrows():
        attack = deepcopy(row.to_dict())
        attack["resource_accessed"] = "Sensitive Archive"
        attack["session_duration"] = random.randint(240, 480)
        attack["label"] = "Attack"
        attack["attack_type"] = "Low-and-Slow Exfiltration"
        attacks.append(attack)

    return attacks


def inject_all_attacks(logs_df, attacks_per_type=100):
    attack_records = []

    attack_records.extend(inject_brute_force_attack(logs_df, attacks_per_type))
    attack_records.extend(inject_impossible_travel_attack(logs_df, attacks_per_type))
    attack_records.extend(inject_credential_stuffing_attack(logs_df, attacks_per_type))
    attack_records.extend(inject_device_spoofing_attack(logs_df, attacks_per_type))
    attack_records.extend(inject_lateral_movement_attack(logs_df, attacks_per_type))
    attack_records.extend(inject_insider_drift_attack(logs_df, attacks_per_type))
    attack_records.extend(inject_low_and_slow_exfiltration_attack(logs_df, attacks_per_type))

    attack_df = pd.DataFrame(attack_records)
    final_df = pd.concat([logs_df, attack_df], ignore_index=True)
    final_df = final_df.sample(frac=1, random_state=42).reset_index(drop=True)
    return final_df


if __name__ == "__main__":
    print("Import this module into generate_logs.py and call inject_all_attacks().")
