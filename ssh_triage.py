import argparse
import re
from collections import Counter, defaultdict

FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def defang_ip(ip: str) -> str:
    return ip.replace(".", "[.]")


def parse_auth_log(file_path: str, threshold: int = 5) -> None:
    failed_by_ip = Counter()
    users_by_ip = defaultdict(set)
    accepted_by_ip = defaultdict(list)

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            fail_match = FAILED_RE.search(line)
            if fail_match:
                ip = fail_match.group("ip")
                user = fail_match.group("user")
                failed_by_ip[ip] += 1
                users_by_ip[ip].add(user)
                continue

            acc_match = ACCEPTED_RE.search(line)
            if acc_match:
                ip = acc_match.group("ip")
                user = acc_match.group("user")
                accepted_by_ip[ip].append(user)

    print(f"=== SSH AUTH LOG TRIAGE REPORT: {file_path} ===\n")
    print(f"Threshold: >= {threshold} failed attempts\n")

    flagged = [(ip, count) for ip, count in failed_by_ip.most_common() if count >= threshold]

    if not flagged:
        print("[INFO] No IP addresses exceeded the brute-force threshold.")
        return

    for ip, count in flagged:
        defanged = defang_ip(ip)
        targeted_users = ", ".join(sorted(users_by_ip[ip]))
        successful_logins = accepted_by_ip.get(ip, [])

        if successful_logins:
            severity = "CRITICAL (Brute-force + Successful Login)"
            action = "Escalate to L2/IR, isolate host or revoke session, block IP at firewall, check user persistence."
        else:
            severity = "MEDIUM (Brute-force Attempt Only)"
            action = "Block IP at firewall/fail2ban, verify no weak passwords exist, continue monitoring."

        print(f"Source IP      : {defanged}")
        print(f"Failed Attempts: {count}")
        print(f"Targeted Users : {targeted_users}")
        if successful_logins:
            print(f"Accepted Users : {', '.join(sorted(set(successful_logins)))}")
        print(f"Severity       : {severity}")
        print(f"Next Steps     : {action}")
        print("-" * 50)


def main():
    parser = argparse.ArgumentParser(
        description="Lightweight Linux auth.log parser for L1 SSH brute-force triage."
    )
    parser.add_argument("logfile", help="Path to SSH auth.log file")
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Minimum failed attempts to flag an IP (default: 5)",
    )
    args = parser.parse_args()
    parse_auth_log(args.logfile, args.threshold)


if __name__ == "__main__":
    main()
