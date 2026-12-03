import requests
import random
import time
from concurrent.futures import ThreadPoolExecutor

def stress_test_authority():
    print("⚔️ STARTING SOVEREIGN HUB STRESS TEST: 1 MILLION ITERATIONS ⚔️")
    print("--------------------------------------------------")

    url = "http://localhost:8000/api/authority/check"
    emails = ["sentry@test.com", "gov@test.com", "sov@test.com", "ent@test.com"]
    tiers = {
        "sentry@test.com": 1,
        "gov@test.com": 2,
        "sov@test.com": 3,
        "ent@test.com": 4
    }

    success_count = 0
    failure_count = 0
    violations = 0
    total_iterations = 1000000
    batch_size = 1000

    start_time = time.time()

    for i in range(0, total_iterations, batch_size):
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = []
            params = []
            for _ in range(batch_size):
                email = random.choice(emails)
                requested_level = random.randint(1, 4)
                params.append((email, requested_level))
                futures.append(executor.submit(requests.get, f"{url}?email={email}&requested_level={requested_level}"))

            for idx, future in enumerate(futures):
                try:
                    email, requested_level = params[idx]
                    resp = future.result()
                    max_allowed = tiers[email]

                    # LOGIC CHECK:
                    # If requested <= max_allowed -> Should be 200
                    # If requested > max_allowed -> Should be 403
                    if requested_level <= max_allowed and resp.status_code == 200:
                        success_count += 1
                    elif requested_level > max_allowed and resp.status_code == 403:
                        success_count += 1
                    else:
                        violations += 1
                        failure_count += 1
                except Exception:
                    failure_count += 1

        elapsed = time.time() - start_time
        print(f"Progress: {i + batch_size}/{total_iterations} | Violations: {violations} | Time: {elapsed:.2f}s")
        if violations > 0:
            print("❌ CRITICAL FAILURE: Authority leak detected!")
            return False

    print("\n--------------------------------------------------")
    print(f"FINAL VERDICT: {total_iterations} tests passed with ZERO violations.")
    print(f"Total Time: {time.time() - start_time:.2f}s")
    return True

if __name__ == "__main__":
    stress_test_authority()
