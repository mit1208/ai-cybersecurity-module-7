import argparse
import json
import os
import requests
from google import genai

# Configuration
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
PR_NUMBER = os.getenv("PR_NUMBER")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

def get_suggested_fix(check_id, message, file_path, code_content, line_no):
    """Analyzes the semgrep vulnerability and provides a clear, rephrased explanation using Gemini."""
    if not GEMINI_API_KEY:
        return "GEMINI_API_KEY not set. Cannot get AI suggestion."

    client = genai.Client(api_key=GEMINI_API_KEY)
    
    prompt = f"""
    You are 'Antigravity Security Bot', an elite security researcher. 
    Analyze the following finding from a Semgrep scan and rephrase it into a helpful, professional GitHub PR comment.
    
    DETECTION DETAILS:
    - Rule ID: {check_id}
    - Severity: {message.split('.')[0] if '.' in message else 'High'}
    - Location: {file_path} (Line {line_no})
    - Original Tool Message: {message}
    
    CODE CONTEXT:
    ```
    {code_content}
    ```
    
    YOUR TASK:
    1. Rephrase the finding to be more human-readable and educational.
    2. Explicitly state WHY this is a security risk (Impact).
    3. Provide a 'Suggested Fix' code block.
    4. Keep the tone professional, encouraging, and concise. Use Markdown for formatting.
    
    FORMATTING RULES:
    - Use '### 🔴 Security Finding: [Concise Name]' as header.
    - Use '#### 🛡️ Suggested Fix' for the solution.
    - Do not include meta-talk like 'Here is your rephrased comment'.
    """
    
    try:
        response = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=prompt,
        )
        return response.text.strip()
    except Exception as e:
        return f"⚠️ **Security Bot Error:** Failed to generate analysis for `{check_id}`. Error: {e}"


def post_pr_comment(body):
    """Posts a comment to the GitHub PR."""
    owner = "mit1208"
    repo = "ai-cybersecurity-module-7"

    if not PR_NUMBER:
        print("\n[LOCAL PREVIEW] Comment would be posted to PR:")
        print(body)
        return

    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{PR_NUMBER}/comments"
    
    headers = {
        "Authorization": f"token {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json",
    }
    data = {"body": body}
    try:
        r = requests.post(url, headers=headers, json=data)
        r.raise_for_status()
        print(f"Successfully posted comment to PR #{PR_NUMBER}")
    except Exception as e:
        print(f"Error posting comment: {e}")


def process_semgrep_json(json_file):
    if not os.path.exists(json_file):
        print(f"Error: {json_file} not found.")
        return

    with open(json_file, "r") as f:
        data = json.load(f)

    results = data.get("results", [])

    if not results:
        summary = "✅ **Security Bot Update**: Semgrep scan completed with **0 findings**. Great job!"
        print(summary)
        if PR_NUMBER:
            post_pr_comment(summary)
        return

    print(f"Found {len(results)} issues. Rephrasing with Gemini AI bot...\n")

    findings_summary = []
    
    for idx, result in enumerate(results):
        check_id = result.get("check_id")
        path = result.get("path")
        line = result.get("start", {}).get("line")
        message = result.get("extra", {}).get("message")

        print(f"--- Rephrasing Issue {idx + 1}: {check_id} ---")

        try:
            # Only read a window around the line to save tokens/context if needed, 
            # but for this module, full file is fine.
            with open(path, "r") as source_file:
                code_content = source_file.read()
        except Exception as e:
            code_content = "[Could not read source code]"

        ai_analysis = get_suggested_fix(check_id, message, path, code_content, line)
        
        # Format the final comment for this specific finding
        full_comment = f"{ai_analysis}\n\n---\n*Reported by [Antigravity Security Bot](https://github.com/apps/antigravity-security)*"
        
        findings_summary.append(f"- **{check_id}** at `{path}:{line}`")
        
        post_pr_comment(full_comment)

    # Post a final summary if there were multiple findings
    if len(results) > 0 and PR_NUMBER:
        summary_body = f"🚀 **Security Bot Summary**: I've analyzed **{len(results)}** potential security issues in this PR. Please review my suggestions above."
        post_pr_comment(summary_body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Antigravity Security Bot - Semgrep Analysis")
    parser.add_argument("json_file", help="Path to Semgrep JSON")
    args = parser.parse_args()
    process_semgrep_json(args.json_file)
