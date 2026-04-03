"""
Minimal test: scan the test_decoded_ioc.jpg and dump the full ioc_detections.
"""
from single_image_scanner import SingleImageScanner

scanner = SingleImageScanner()
results = scanner.scan_image("test_decoded_ioc.jpg", generate_reports=False)

print("is_threat:", results.get("is_threat"))
print("pattern_hits count:", len(results.get("pattern_hits", [])))
print("ioc_detections count:", len(results.get("ioc_detections", [])))

for hit_name, hit_details, _ in results.get("pattern_hits", []):
    print(f"  HIT NAME: {hit_name}")
    print(f"  encoding: {hit_details.get('encoding')}")
    print(f"  decoded_payload: {str(hit_details.get('decoded_payload', ''))[:50]}")
    print(f"  full_decoded_payload: {str(hit_details.get('full_decoded_payload', ''))[:50]}")
    print()

print("\nIOC DETECTIONS:")
for ioc in results.get("ioc_detections", []):
    print(ioc)
