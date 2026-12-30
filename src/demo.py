import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.reviewer import SAMPLE_BAD_CODE, markdown_report, review_source

def main():
    print(markdown_report(review_source(SAMPLE_BAD_CODE, "sample_bad.py")))
    clean = "def add(a, b):\n    \"\"\"Add two numbers.\"\"\"\n    return a + b\n"
    print(markdown_report(review_source(clean, "clean.py")))

if __name__ == "__main__":
    main()
