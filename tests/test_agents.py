import unittest
import sys
import os

# Adjust sys.path to run tests from the root directory of the project
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from agents import detect_input_type, LinkScamAgent, EmailScamAgent, PhoneScamAgent, analyze_input

class TestScamDetectorAgents(unittest.TestCase):

    def test_input_type_detection(self):
        # Emails
        self.assertEqual(detect_input_type("test@example.com"), "email")
        self.assertEqual(detect_input_type("official.support@paypal-security.net"), "email")
        
        # Phone Numbers
        self.assertEqual(detect_input_type("+1-800-555-0199"), "phone")
        self.assertEqual(detect_input_type("19001234567"), "phone")
        self.assertEqual(detect_input_type("+447012345678"), "phone")
        self.assertEqual(detect_input_type("(555) 123-4567"), "phone")
        
        # Links
        self.assertEqual(detect_input_type("https://www.google.com"), "link")
        self.assertEqual(detect_input_type("http://paypal.com/login"), "link")
        self.assertEqual(detect_input_type("google.com"), "link")
        self.assertEqual(detect_input_type("sub.domain.website.xyz/path?query=1"), "link")

    def test_link_agent_heuristics(self):
        agent = LinkScamAgent()
        
        # Safe URL
        result_safe = agent.analyze("https://www.google.com")
        self.assertEqual(result_safe["verdict"], "SAFE")
        self.assertGreaterEqual(result_safe["confidence"], 0.8)
        self.assertTrue(len(result_safe["steps"]) > 0)
        
        # Dangerous Typosquatting
        result_scam = agent.analyze("http://paypa1-update.com")
        self.assertEqual(result_scam["verdict"], "DANGEROUS")
        self.assertTrue(any("impersonation" in d.lower() or "typosquatting" in d.lower() for d in result_scam["details"]))
        
        # Bad TLD
        result_tld = agent.analyze("https://chase-bank.xyz")
        self.assertEqual(result_tld["verdict"], "DANGEROUS") # contains brand + bad tld, or brand impersonation

    def test_email_agent_heuristics(self):
        agent = EmailScamAgent()
        
        # Safe Email
        result_safe = agent.analyze("support@netflix.com")
        # In our logic, support@netflix.com won't trigger brand impersonation warnings because the domain IS netflix.com
        self.assertEqual(result_safe["verdict"], "SAFE")
        
        # Dangerous mimicry
        result_scam = agent.analyze("netflix-support@gmail.com")
        self.assertEqual(result_scam["verdict"], "DANGEROUS")
        self.assertTrue(any("free public" in d.lower() or "free" in d.lower() for d in result_scam["details"]))

    def test_phone_agent_heuristics(self):
        agent = PhoneScamAgent()
        
        # Premium rate
        result_scam = agent.analyze("+447012345678")
        self.assertEqual(result_scam["verdict"], "DANGEROUS")
        
        # Toll Free Suspicious
        result_susp = agent.analyze("+1-888-555-0199")
        self.assertEqual(result_susp["verdict"], "SUSPICIOUS")

    def test_analyze_input_orchestration(self):
        res_link = analyze_input("https://www.google.com")
        self.assertEqual(res_link["input_type"], "link")
        
        res_email = analyze_input("billing-update@gmail.com")
        self.assertEqual(res_email["input_type"], "email")
        self.assertEqual(res_email["verdict"], "DANGEROUS")

    def test_community_feedback_adjustments(self):
        from unittest.mock import patch
        
        # Test case 1: Safe target, but has community SCAM reports -> should lower confidence and switch verdict
        with patch('agents.load_reports_count') as mock_load:
            # 1 scam report
            mock_load.return_value = (1, 0)
            res = analyze_input("https://www.google.com")
            # Google is base SAFE. With 1 scam report, it should remain SAFE but confidence should decrease from 0.90 to 0.75
            self.assertEqual(res["verdict"], "SAFE")
            self.assertEqual(res["confidence"], 0.75) # 0.90 - 0.15
            self.assertTrue(any("Community Warning" in d for d in res["details"]))
            
        with patch('agents.load_reports_count') as mock_load:
            # 2 scam reports -> should switch verdict to SUSPICIOUS (questionable)
            mock_load.return_value = (2, 0)
            res = analyze_input("https://www.google.com")
            self.assertEqual(res["verdict"], "SUSPICIOUS")
            self.assertEqual(res["confidence"], 0.70) # min(0.60 + 0.10, 0.85)
            self.assertTrue(any("Verdict Override" in d for d in res["details"]))
            
        # Test case 2: Dangerous target, but has community SAFE reports -> should lower confidence
        with patch('agents.load_reports_count') as mock_load:
            # 2 safe reports
            mock_load.return_value = (0, 2)
            res = analyze_input("http://paypa1-update.com")
            # paypa1-update is base DANGEROUS. With 2 safe reports, confidence should decrease
            self.assertEqual(res["verdict"], "DANGEROUS")
            self.assertEqual(res["confidence"], 0.75) # 0.95 - 0.20
            self.assertTrue(any("Community Dispute" in d for d in res["details"]))

if __name__ == "__main__":
    unittest.main()
