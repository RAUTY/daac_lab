import yaml
import glob
import sys

REQUIRED_FIELDS = ["id", "name", "author", "severity", "mitre_attack", "search"]
ALLOWED_SEVERITIES = ["low", "medium", "high", "critical"]

def validate_rule(filepath):
    errors=[]

    try:
        with open(filepath,"r") as f:
            rule=yaml.safe_load(f)
    except yaml.YAMLError as e:
        return [f"Invalid YAML syntax: {e}"]

    if not isinstance(rule,dict):
        return ["File is empty or not valid key-value pairs"]

    for field in REQUIRED_FIELDS:
        if field not in rule or not rule[field]:
            errors.append(f"Missing or empty field: {field}")

    if "severity" in rule and rule["severity"] not in ALLOWED_SEVERITIES:
        errors.append(f"Invalid severity: {rule['severity']}")     

    if "mitre_attack" in rule and not isinstance(rule["mitre_attack"], list):
        errors.append("mitre_attack must be a list (e.g., - T1071)")  

    if "search" in rule and "index=" not in str(rule["search"]).lower():
        errors.append("SPL search must include 'index='")

    return errors


def main():
    rule_files=glob.glob("detections/*.yml")     

    if not rule_files:
        print("No detection rules found in detections/!")
        sys.exit(1)

    has_errors = False

    for filepath in rule_files:
        errors = validate_rule(filepath)

        if errors:
            has_errors= True
            print(f"[FAIL] {filepath}")
            for err in errors:
                print(f"   - {err}")
        else:
            print(f"[PASS] {filepath}")
    if has_errors:
        print("\nValidation FAILED.")
        sys.exit(1)

    print("\nAll detection rules PASSED!")
    sys.exit(0)


if __name__ == "__main__":
    main()


