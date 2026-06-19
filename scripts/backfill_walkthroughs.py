#!/usr/bin/env python3
"""
V Hunt — Mutation Engine Backfill Script
════════════════════════════════════════
Finds all existing mutation variants where attack_walkthrough or defense_playbook
is NULL/empty and re-enriches them using the Groq API.

Run this ONCE after deploying the fixed mutation_engine.py.

Usage:
    cd /opt/vhunt
    python3 scripts/backfill_walkthroughs.py

Options:
    --dry-run     Show what would be fixed without making API calls
    --limit N     Process at most N variants (default: 100)
    --variant ID  Fix a specific variant by ID only
"""
import sys
import os
import argparse
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

def main():
    parser = argparse.ArgumentParser(description="Backfill missing attack_walkthrough and defense_playbook")
    parser.add_argument("--dry-run", action="store_true", help="Show what would be fixed, no API calls")
    parser.add_argument("--limit", type=int, default=100, help="Max variants to process (default: 100)")
    parser.add_argument("--variant", type=str, default=None, help="Fix a specific variant ID only")
    args = parser.parse_args()

    print("=" * 60)
    print("V Hunt — Mutation Engine Backfill v1.8.1")
    print("=" * 60)

    # Load env
    try:
        from dotenv import load_dotenv
        load_dotenv("/opt/vhunt/.env")
    except ImportError:
        # Manual .env load
        env_path = Path("/opt/vhunt/.env")
        if env_path.exists():
            for line in env_path.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip())

    groq_key = os.getenv("GROQ_API_KEY", "").strip()
    if not groq_key and not args.dry_run:
        print("ERROR: GROQ_API_KEY not set in /opt/vhunt/.env")
        print("       Set it and retry, or use --dry-run to preview only.")
        sys.exit(1)

    print(f"Groq API key: {'✓ configured' if groq_key else '✗ missing'}")
    print(f"Mode: {'DRY RUN (no API calls)' if args.dry_run else 'LIVE (will call Groq API)'}")
    print(f"Limit: {args.limit} variants")
    if args.variant:
        print(f"Target: {args.variant} only")
    print()

    # Check current state
    try:
        from core.config import get_db
        from modules.mutation_engine import init_mutation_tables, backfill_missing_walkthroughs, mutation_stats
        import json

        init_mutation_tables()

        # Pre-flight stats
        stats = mutation_stats()
        print(f"Current state:")
        print(f"  Total variants  : {stats.get('variants', 0)}")
        print(f"  With walkthrough: {stats.get('with_walkthrough', 0)}")
        print(f"  With playbook   : {stats.get('with_playbook', 0)}")
        missing = stats.get('variants', 0) - stats.get('with_walkthrough', 0)
        print(f"  Need backfill   : {missing}")
        print()

        if missing == 0 and not args.variant:
            print("✓ All variants already have walkthrough data. Nothing to do.")
            return

        # If targeting a single variant
        if args.variant:
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT variant_id, title, attack_walkthrough FROM mutation_variants WHERE variant_id=?", (args.variant,))
            row = c.fetchone()
            conn.close()
            if not row:
                print(f"ERROR: Variant {args.variant} not found in DB")
                sys.exit(1)
            current_wt = row[2]
            print(f"Variant: {row[0]} — {row[1]}")
            print(f"Current attack_walkthrough: {current_wt[:80] if current_wt else 'NULL/empty'}")
            print()

            if args.dry_run:
                print("[DRY RUN] Would re-enrich this variant.")
                return

            # Temporarily patch the query to only hit this variant
            conn = get_db()
            c = conn.cursor()
            c.execute("UPDATE mutation_variants SET attack_walkthrough=NULL, defense_playbook=NULL WHERE variant_id=?", (args.variant,))
            conn.commit()
            conn.close()
            print("Cleared existing data for re-enrichment...")

        # Run backfill
        if args.dry_run:
            result = backfill_missing_walkthroughs(dry_run=True, limit=args.limit)
        else:
            print("Starting backfill... (this will take a few minutes due to API rate limiting)")
            print("Each variant requires 1 Groq API call + 1.5s sleep between calls")
            estimated_seconds = missing * 3
            print(f"Estimated time: ~{estimated_seconds // 60}m {estimated_seconds % 60}s for {missing} variants")
            print()
            result = backfill_missing_walkthroughs(dry_run=False, limit=args.limit)

        # Post-flight stats
        print()
        print("=" * 60)
        print("Results:")
        print(f"  Found   : {result['total_found']}")
        print(f"  Fixed   : {result['fixed']}")
        print(f"  Failed  : {result['failed']}")
        print(f"  Skipped : {result['skipped']}")
        print()

        if not args.dry_run:
            stats_after = mutation_stats()
            print(f"Updated state:")
            print(f"  With walkthrough: {stats_after.get('with_walkthrough', 0)} / {stats_after.get('variants', 0)}")
            print(f"  With playbook   : {stats_after.get('with_playbook', 0)} / {stats_after.get('variants', 0)}")

        if result['fixed'] > 0:
            print()
            print("✓ Backfill complete. Restart V Hunt to see updated variants.")
            print("  bash /opt/vhunt/run.sh")

    except ImportError as e:
        print(f"ERROR: Could not import V Hunt modules: {e}")
        print("Make sure you're running from /opt/vhunt/ or that the path is correct.")
        sys.exit(1)
    except Exception as e:
        print(f"ERROR: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
