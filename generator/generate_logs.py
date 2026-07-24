import random
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
from faker import Faker

from attack_generator import inject_all_attacks
# -----------------------------
# Initialize Faker and Seeds
# -----------------------------

fake = Faker()

# Make results reproducible
random.seed(42)
np.random.seed(42)
Faker.seed(42)

# -----------------------------
# Office Locations
# -----------------------------

LOCATIONS = {
    "Bengaluru": (12.9716, 77.5946),
    "Hyderabad": (17.3850, 78.4867),
    "Delhi": (28.6139, 77.2090),
    "Mumbai": (19.0760, 72.8777),
    "Chennai": (13.0827, 80.2707),
    "Pune": (18.5204, 73.8567),

    # Used for attack simulation
    "London": (51.5074, -0.1278),
    "Singapore": (1.3521, 103.8198),
    "New York": (40.7128, -74.0060)
}

# -----------------------------
# Enterprise Role Definitions
# -----------------------------

ROLES = {

    "Software Engineer": {
        "location": "Bengaluru",
        "working_hours": (9, 18),
        "devices": ["Office Laptop"],
        "resources": [
            "GitHub",
            "Jira",
            "CI/CD",
            "Wiki"
        ]
    },

    "DevOps Engineer": {
        "location": "Hyderabad",
        "working_hours": (8, 17),
        "devices": ["Office Laptop"],
        "resources": [
            "Kubernetes",
            "Docker",
            "CI/CD",
            "Server"
        ]
    },

    "HR": {
        "location": "Delhi",
        "working_hours": (9, 17),
        "devices": ["Office Laptop"],
        "resources": [
            "HR Portal",
            "Email"
        ]
    },

    "Finance": {
        "location": "Mumbai",
        "working_hours": (9, 17),
        "devices": ["Office Laptop"],
        "resources": [
            "Finance Server",
            "ERP",
            "Email"
        ]
    },

    "Security Analyst": {
        "location": "Bengaluru",
        "working_hours": (0, 23),
        "devices": ["SOC Workstation"],
        "resources": [
            "SIEM",
            "Firewall",
            "Logs"
        ]
    },

    "Manager": {
        "location": "Chennai",
        "working_hours": (9, 18),
        "devices": ["Office Laptop"],
        "resources": [
            "Email",
            "Dashboard",
            "Reports"
        ]
    },

    "Admin": {
        "location": "Bengaluru",
        "working_hours": (0, 23),
        "devices": ["Admin Workstation"],
        "resources": [
            "Servers",
            "Database",
            "IAM"
        ]
    },

    "Contractor": {
        "location": "Pune",
        "working_hours": (10, 17),
        "devices": ["Personal Laptop"],
        "resources": [
            "Wiki",
            "GitHub"
        ]
    }

}

# -----------------------------
# Generate Employee Profiles
# -----------------------------

def generate_employee_profiles(num_employees=300):
    """
    Generate realistic employee profiles.
    """

    employees = []

    role_list = list(ROLES.keys())

    for i in range(1, num_employees + 1):

        role = random.choice(role_list)
        role_info = ROLES[role]

        employee = {
            "entity_id": f"EMP{i:04d}",

            "name": fake.name(),

            "email": f"emp{i:04d}@company.com",

            "role": role,

            "department": role,

            "home_location": role_info["location"],

            "working_hours": role_info["working_hours"],

            "device": random.choice(role_info["devices"]),

            "device_fingerprint": fake.uuid4(),

            "normal_ip": fake.ipv4_private(),

            "allowed_resources": role_info["resources"],

            "manager": random.choice([True, False])
        }

        employees.append(employee)

    return employees

# -----------------------------
# Test
# -----------------------------



# -----------------------------
# Generate Normal Activity Logs
# -----------------------------

def generate_normal_logs(employees, logs_per_employee=20):

    logs = []

    start_date = datetime(2026, 7, 1)

    for emp in employees:

        start_hour, end_hour = emp["working_hours"]

        for _ in range(logs_per_employee):

            day = random.randint(0, 29)

            hour = random.randint(start_hour, end_hour)

            minute = random.randint(0, 59)

            timestamp = start_date + timedelta(
                days=day,
                hours=hour,
                minutes=minute
            )

            log = {

                "entity_id": emp["entity_id"],

                "entity_type": "Employee",

                "timestamp": timestamp,

                "source_ip": emp["normal_ip"],

                "geo_location": emp["home_location"],

                "resource_accessed": random.choice(emp["allowed_resources"]),

                "auth_method": random.choice([
                    "Password",
                    "SSO",
                    "MFA"
                ]),

                "session_duration": random.randint(5, 180),

                "device_fingerprint": emp["device_fingerprint"],

                "command_sequence": random.choice([
                    "login",
                    "open_resource",
                    "edit",
                    "save",
                    "logout"
                ]),

                "label": "Normal",

                "attack_type": "None"
            }

            logs.append(log)

    return pd.DataFrame(logs)


if __name__ == "__main__":

    print("=" * 60)
    print("Generating Employee Profiles...")
    print("=" * 60)

    employees = generate_employee_profiles(300)

    print(f"Generated {len(employees)} employee profiles.\n")

    print("=" * 60)
    print("Generating Normal Logs...")
    print("=" * 60)

    normal_logs = generate_normal_logs(
        employees,
        logs_per_employee=20
    )

    print(f"Generated {len(normal_logs)} normal logs.\n")

    normal_logs.to_csv(
        "data/normal_logs.csv",
        index=False
    )

    print("Saved normal_logs.csv\n")

    print("=" * 60)
    print("Injecting Cyber Attacks...")
    print("=" * 60)

    enterprise_logs = inject_all_attacks(
        normal_logs,
        attacks_per_type=100
    )

    enterprise_logs.to_csv(
        "data/enterprise_logs.csv",
        index=False
    )

    attack_logs = len(enterprise_logs) - len(normal_logs)

    print("\nDataset Statistics")
    print("-" * 40)
    print(f"Normal Logs : {len(normal_logs)}")
    print(f"Attack Logs : {attack_logs}")
    print(f"Total Logs  : {len(enterprise_logs)}")
    print("-" * 40)

    print("\nAttack Distribution:")
    print(enterprise_logs["attack_type"].value_counts())

    print("\nFiles Saved:")
    print("data/normal_logs.csv")
    print("data/enterprise_logs.csv")

    print("\nDataset generation completed successfully!")