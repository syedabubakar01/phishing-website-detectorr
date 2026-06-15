from virustotal import get_vt_report

result = get_vt_report("https://google.com")

try:
    stats = result["data"]["attributes"]["last_analysis_stats"]

    print("\nVirusTotal Stats:")
    print(stats)

except Exception as e:
    print("Not found:", e)