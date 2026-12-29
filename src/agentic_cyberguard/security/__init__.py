"""
The security module, designed from the OWASP Top 10 for LLM Applications 2026.

    To change...                                         edit
    what is checked, where, and what then happens        policy.py
    a number (length, requests, time, rows)              limits.py
    the tools an agent may use                           rules/permissions.py
    how a problem is detected                            rules/

guardrails.py is the entrance: the agents, the harness and the tools import only
`guardrails` and `limits`. Everything is plain code and costs no LLM request.
"""
