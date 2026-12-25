"""
Evaluation queries for comparing Semantic Search,
BM25 Search and Hybrid Search.
"""

EVALUATION_QUERIES = {

    # 1. Exact technical identifiers
    "exact_identifiers": [
        "T1110.003",
        "T1110.004",
        "T1110.001",
        "T1078",
    ],

    # 2. Incident investigation
    "investigation": [
        "How should an analyst investigate repeated failed SSH logins?",

        "How can we identify password spraying across multiple accounts?",

        "What evidence is required to investigate credential stuffing?",

        "How can we identify suspicious activity involving valid accounts?",
    ],

    # 3. Security recommendations
    "recommendations": [
        "What are the recommended phishing-resistant MFA methods?",

        "How can organizations prevent brute force attacks?",

        "What are the recommended password security requirements?",

        "How should authentication rate limiting be implemented?",
    ],

    # 4. Incident response
    "incident_response": [
        "What should an analyst do after detecting a compromised account?",

        "How should a suspected authentication incident be contained?",

        "What evidence should be preserved during incident response?",

        "When should a security incident be escalated?",
    ],

    # 5. Natural language paraphrases
    "paraphrases": [
        "Someone keeps trying different passwords on my account.",

        "Many employees received unexpected login approval requests.",

        "A user logged in from two distant countries within minutes.",

        "Someone is trying the same password on many different accounts.",
    ],
}