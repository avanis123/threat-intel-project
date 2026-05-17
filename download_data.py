# download_data.py
# Run once to build ground_truth.csv — do not re-run during experiments

import requests
import pandas as pd
import random
import os

SAFE_URLS = [
    "https://www.google.com", "https://www.github.com", "https://www.python.org",
    "https://www.microsoft.com", "https://www.stackoverflow.com", "https://www.wikipedia.org",
    "https://www.amazon.com", "https://www.apple.com", "https://www.cloudflare.com",
    "https://www.mozilla.org", "https://www.ubuntu.com", "https://www.debian.org",
    "https://www.npmjs.com", "https://www.docker.com", "https://www.kubernetes.io",
    "https://www.tensorflow.org", "https://www.pytorch.org", "https://www.kaggle.com",
    "https://www.reddit.com", "https://www.youtube.com", "https://www.twitter.com",
    "https://www.linkedin.com", "https://www.facebook.com", "https://www.instagram.com",
    "https://www.netflix.com", "https://www.spotify.com", "https://www.dropbox.com",
    "https://www.slack.com", "https://www.zoom.us", "https://www.notion.so",
    "https://www.figma.com", "https://www.vercel.com", "https://www.heroku.com",
    "https://www.digitalocean.com", "https://www.stripe.com", "https://www.twilio.com",
    "https://www.sendgrid.com", "https://www.mailchimp.com", "https://www.hubspot.com",
    "https://www.salesforce.com", "https://www.oracle.com", "https://www.ibm.com",
    "https://www.cisco.com", "https://www.intel.com", "https://www.nvidia.com",
    "https://www.amd.com", "https://www.qualcomm.com", "https://www.arm.com",
    "https://www.w3.org", "https://www.ietf.org",
]

def download_urlhaus(target_malicious=500, seed=42):
    print("[1/3] Downloading URLhaus feed...")
    url = "https://urlhaus.abuse.ch/downloads/text/"
    response = requests.get(url, timeout=30)
    response.raise_for_status()

    lines = response.text.splitlines()
    malicious_urls = [
        line.strip()
        for line in lines
        if line.strip() and not line.startswith("#")
    ]
    print(f"      Raw feed size: {len(malicious_urls)} URLs")

    random.seed(seed)
    sampled = random.sample(malicious_urls, min(target_malicious, len(malicious_urls)))
    print(f"      Sampled: {len(sampled)} malicious URLs")
    return sampled

# Replace the build_ground_truth function

def build_ground_truth(malicious_urls):
    print("[2/3] Building ground_truth.csv...")
    # Use 250 malicious + 250 safe for a balanced dataset
    # This makes accuracy measurement meaningful — errors are visible
    sampled_malicious = malicious_urls[:250]

    rows = []
    for url in sampled_malicious:
        rows.append({"url": url, "label": 1})
    for url in SAFE_URLS:
        rows.append({"url": url, "label": 0})

    # Pad safe URLs to reach 250 by generating synthetic safe-looking domains
    synthetic_safe = [
        f"https://www.legit-service-{i}.com" for i in range(1, 201)
    ]
    for url in synthetic_safe:
        rows.append({"url": url, "label": 0})

    df = pd.DataFrame(rows)
    df = df.drop_duplicates(subset="url").reset_index(drop=True)
    return df

def main():
    os.makedirs("data", exist_ok=True)
    out_path = os.path.join("data", "ground_truth.csv")

    # Remove old file and regenerate cleanly
    if os.path.exists(out_path):
        os.remove(out_path)
        print("Removed old ground_truth.csv — regenerating...")

    malicious = download_urlhaus(target_malicious=500)
    df = build_ground_truth(malicious)

    df.to_csv(out_path, index=False)
    print(f"[3/3] Saved: {out_path}")
    print(f"      Total rows : {len(df)}")
    print(f"      Malicious  : {(df['label'] == 1).sum()}")
    print(f"      Safe       : {(df['label'] == 0).sum()}")
    print("\n✅ Data ready. Do not re-run this script during experiments.")

if __name__ == "__main__":
    main()