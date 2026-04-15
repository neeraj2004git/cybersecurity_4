#!/usr/bin/env python3
"""
password_checker.py - Password Strength Checker
CampusPe Cybersecurity Assignment
"""

import re


def check_password_strength(password: str) -> dict:
    """Evaluate password strength and return score + feedback."""
    checks = {
        "length":    len(password) >= 8,
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "lowercase": bool(re.search(r"[a-z]", password)),
        "digit":     bool(re.search(r"\d", password)),
        "special":   bool(re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", password)),
    }

    score = sum(checks.values())

    if score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Medium"
    else:
        rating = "Strong"

    recommendations = []
    if not checks["length"]:
        recommendations.append("Use at least 8 characters.")
    if not checks["uppercase"]:
        recommendations.append("Add at least one uppercase letter (A-Z).")
    if not checks["lowercase"]:
        recommendations.append("Add at least one lowercase letter (a-z).")
    if not checks["digit"]:
        recommendations.append("Add at least one number (0-9).")
    if not checks["special"]:
        recommendations.append("Add at least one special character (e.g. !@#$%).")

    return {
        "password": password,
        "score": score,
        "rating": rating,
        "checks": checks,
        "recommendations": recommendations,
    }


def display_results(result: dict) -> None:
    print("\n" + "=" * 45)
    print(f"  Password Analysis")
    print("=" * 45)
    print(f"  Password : {'*' * len(result['password'])}")
    print(f"  Score    : {result['score']} / 5")
    print(f"  Rating   : {result['rating']}")
    print("-" * 45)
    print("  Criteria Checks:")
    labels = {
        "length":    "Min 8 characters",
        "uppercase": "Uppercase letter",
        "lowercase": "Lowercase letter",
        "digit":     "Number (0-9)",
        "special":   "Special character",
    }
    for key, label in labels.items():
        status = "✔" if result["checks"][key] else "✘"
        print(f"    [{status}] {label}")

    if result["recommendations"]:
        print("-" * 45)
        print("  Recommendations:")
        for tip in result["recommendations"]:
            print(f"    • {tip}")
    else:
        print("\n  Great password! No improvements needed.")
    print("=" * 45 + "\n")


def main():
    print("Password Strength Checker")
    print("-" * 45)
    password = input("Enter password to check: ")

    if not password:
        print("Error: Password cannot be empty.")
        return

    result = check_password_strength(password)
    display_results(result)


if __name__ == "__main__":
    main()
