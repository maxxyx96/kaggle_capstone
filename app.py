import os
import json
import datetime
import re
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

# Load env variables from .env if present
load_dotenv()

from agents import analyze_input, detect_input_type, CommentReviewAgent

app = Flask(__name__)

# Ensure templates and static dirs are correctly configured
app.template_folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'templates')
app.static_folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')

REPORTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reports.json')

def load_reports():
    if not os.path.exists(REPORTS_FILE):
        return []
    try:
        with open(REPORTS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return []

def save_reports(reports):
    try:
        with open(REPORTS_FILE, 'w', encoding='utf-8') as f:
            json.dump(reports, f, indent=2, ensure_ascii=False)
        return True
    except Exception:
        return False

def validate_and_sanitize_comment(comment: str) -> tuple[bool, str]:
    """
    Validates and sanitizes comment text.
    Allows only letters, numbers, spaces, and common punctuation: . , ! ? ' " ( ) -
    Returns (is_valid, error_message)
    """
    cleaned = comment.strip()
    if not cleaned:
        return False, "Comment cannot be empty."
    if len(cleaned) < 3:
        return False, "Comment must be at least 3 characters long."
    if len(cleaned) > 500:
        return False, "Comment must not exceed 500 characters."
    
    # Regex: only words, numbers, spaces, and common punctuations (+ : @ [ ] _ allowed)
    pattern = r'^[a-zA-Z0-9\s\.,!\?\'"\(\)\-\+:@\[\]_]+$'
    if not re.match(pattern, cleaned):
        return False, "Comment contains invalid characters. Only letters, numbers, spaces, and common punctuation (. , ! ? ' \" ( ) - + : @ [ ] _) are allowed."
        
    return True, cleaned

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/detect-type', methods=['POST'])
def handle_detect_type():
    data = request.get_json() or {}
    user_input = data.get('input', '').strip()
    if not user_input:
        return jsonify({'type': 'unknown'})
    
    input_type = detect_input_type(user_input)
    return jsonify({'type': input_type})

@app.route('/api/detect', methods=['POST'])
def handle_detect():
    data = request.get_json() or {}
    user_input = data.get('input', '').strip()
    
    if not user_input:
        return jsonify({
            'error': 'Input cannot be empty.'
        }), 400
        
    try:
        analysis_result = analyze_input(user_input)
        return jsonify(analysis_result)
    except Exception as e:
        return jsonify({
            'error': f'An error occurred during analysis: {str(e)}'
        }), 500

@app.route('/api/reports', methods=['GET'])
def get_reports():
    """
    Returns list of reports.
    Can filter by 'target' or 'input_type'.
    """
    target = request.args.get('target', '').strip()
    input_type = request.args.get('input_type', '').strip()
    
    reports = load_reports()
    
    if target:
        reports = [r for r in reports if r.get('target', '').lower() == target.lower()]
    elif input_type:
        reports = [r for r in reports if r.get('input_type', '') == input_type]
        
    # Return sorted by timestamp descending
    reports.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    return jsonify(reports)

@app.route('/api/report', methods=['POST'])
def create_report():
    """
    Creates a new community report.
    Validates and sanitizes comment.
    """
    data = request.get_json() or {}
    target = data.get('target', '').strip()
    verdict = data.get('verdict', '').strip().upper()
    comment = data.get('comment', '')
    
    if not target:
        return jsonify({'error': 'Target is required.'}), 400
    if verdict not in ['SCAM', 'SAFE']:
        return jsonify({'error': 'Verdict must be either SCAM or SAFE.'}), 400
        
    # Run Security Controls (CommentReviewAgent) BEFORE adding the comment
    review_agent = CommentReviewAgent()
    review_result = review_agent.review(comment)
    
    # 1. Prompt injection defense
    if review_result.get("is_prompt_injection"):
        return jsonify({'error': 'Security Warning: Submission flagged as a prompt injection attempt. This event has been logged.'}), 400
        
    # 2. AI content defense
    if review_result.get("is_ai_generated"):
        return jsonify({'error': 'Submission Rejected: Comment appears to be AI-generated.'}), 400
        
    # 3. Clean comment (scrubbed data)
    scrubbed_comment = review_result.get("sanitized_comment", comment)
    
    is_valid, comment_or_error = validate_and_sanitize_comment(scrubbed_comment)
    if not is_valid:
        return jsonify({'error': comment_or_error}), 400
        
    input_type = detect_input_type(target)
    reports = load_reports()
    
    # Generate new ID
    new_id = 1
    if reports:
        new_id = max(r.get('id', 0) for r in reports) + 1
        
    new_report = {
        'id': new_id,
        'input_type': input_type,
        'target': target,
        'verdict': verdict,
        'comment': comment_or_error,
        'timestamp': datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    
    reports.append(new_report)
    if save_reports(reports):
        return jsonify(new_report), 201
    else:
        return jsonify({'error': 'Failed to save report to database.'}), 500

if __name__ == '__main__':
    # Startup check for Gemini API Key
    api_key = os.environ.get("GEMINI_API_KEY")
    print("====== GUARDIAN AI STARTUP DIAGNOSTIC ======")
    if api_key:
        print("STATUS: GEMINI_API_KEY detected successfully.")
        print("ENGINE: Live Generative AI Agents active.")
    else:
        print("STATUS: GEMINI_API_KEY is not set.")
        print("ENGINE: Local Heuristics Fallback Engine active.")
        print("TIP: Create a '.env' file in the project folder with:")
        print("     GEMINI_API_KEY=your_key_here")
    print("============================================")

    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=True)
