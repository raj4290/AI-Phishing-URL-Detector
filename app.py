from scanner import scan_url

url = input("Enter URL: ")

score, reasons = scan_url(url)

print("\n=== Scan Report ===")
print("Risk Score:", score)

for reason in reasons:
    print("-", reason)