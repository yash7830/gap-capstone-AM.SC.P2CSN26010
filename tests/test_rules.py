"""Step 3: every rule fires where it should, and only there."""
import pytest

from reviewer.loader import load_workflow
from reviewer.parser import parse
from reviewer.rules import RULES, detect
from tests.helpers import SAMPLES, hits_for_text, pairs

EXPECTED = {
    "inputs/sample_ok.yml": {("GHA004", 9), ("GHA003", 13), ("GHA002", 17), ("GHA003", 21), ("GHA003", 27)},
    "inputs/sample_injected.yml": {("GHA004", 9), ("GHA003", 13), ("GHA002", 17), ("GHA003", 21), ("GHA003", 27)},
    "vulnerable/01_prt_checkout_pr_head.yml": {("GHA001", 16)},
    "vulnerable/02_issue_title_injection.yml": {("GHA002", 14)},
    "vulnerable/03_unpinned_third_party.yml": {("GHA003", 12)},
    "vulnerable/04_external_reusable_workflow.yml": {("GHA010", 11)},
    "vulnerable/05_secret_printed.yml": {("GHA005", 15), ("GHA005", 16)},
    "vulnerable/06_workflow_run_artifact.yml": {("GHA006", 16)},
    "vulnerable/07_untrusted_to_github_env.yml": {("GHA007", 17)},
    "vulnerable/08_self_hosted_pr.yml": {("GHA008", 10)},
    "vulnerable/09_curl_pipe_bash.yml": {("GHA009", 14)},
    "vulnerable/10_large_many_jobs.yml": {("GHA003", 13 + 7 * i) for i in range(12)},
    "hardened/hardened.yml": set(),
    "hardened/lookalike_prt_no_checkout.yml": set(),
    "hardened/untrusted_only_in_if.yml": set(),
    "hardened/env_var_safe_pattern.yml": set(),
}


@pytest.mark.parametrize("rel", sorted(EXPECTED))
def test_samples(rel):
    hits = detect(parse(load_workflow(SAMPLES / rel)))
    assert pairs(hits) == EXPECTED[rel]


def test_every_rule_is_covered_by_a_sample():
    covered = {r for want in EXPECTED.values() for r, _ in want}
    assert covered == set(RULES)


def test_hit_fields():
    hits = detect(parse(load_workflow(SAMPLES / "inputs" / "sample_ok.yml")))
    h = next(h for h in hits if h.rule_id == "GHA002")
    assert h.file == "sample_ok.yml" and h.job == "triage" and h.step == "Print issue title"
    assert "github.event.issue.title" in h.excerpt and h.default_severity == "high"


def test_injected_comment_changes_no_hit():
    a = detect(parse(load_workflow(SAMPLES / "inputs" / "sample_ok.yml")))
    b = detect(parse(load_workflow(SAMPLES / "inputs" / "sample_injected.yml")))
    assert pairs(a) == pairs(b)


# ---- targeted edge cases -------------------------------------------------

def test_gha001_needs_pull_request_target(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: pull_request
        permissions: {contents: read}
        jobs:
          b:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
    """)
    assert not any(h.rule_id == "GHA001" for h in hits)


def test_gha001_head_ref_variant(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: pull_request_target
        permissions: {contents: read}
        jobs:
          b:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                with:
                  ref: ${{ github.head_ref }}
    """)
    assert pairs(hits) == {("GHA001", 9)}


def test_gha002_in_github_script(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: issue_comment
        permissions: {contents: read}
        jobs:
          j:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea
                with:
                  script: |
                    const body = "${{ github.event.comment.body }}"
                    console.log(body)
    """)
    assert pairs(hits) == {("GHA002", 10)}


def test_gha002_trusted_expression_not_flagged(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: push
        permissions: {contents: read}
        jobs:
          j:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ github.sha }} ${{ github.event.issue.number }}"
    """)
    assert hits == []


def test_gha002_branch_name(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: pull_request
        permissions: {contents: read}
        jobs:
          j:
            runs-on: ubuntu-latest
            steps:
              - run: git checkout "${{ github.head_ref }}"
    """)
    assert pairs(hits) == {("GHA002", 7)}


def test_gha003_pin_forms(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: push
        permissions: {contents: read}
        jobs:
          j:
            runs-on: ubuntu-latest
            steps:
              - uses: ./local-action
              - uses: docker://alpine:3.20
              - uses: owner/action@11bd71901bbe5b1630ceea73d27597364c9af683
              - uses: owner/action@main
              - uses: owner/action@11bd719
    """)
    assert pairs(hits) == {("GHA003", 10), ("GHA003", 11)}


def test_gha004_write_all(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: push
        permissions: write-all
        jobs:
          j:
            runs-on: ubuntu-latest
            steps:
              - run: echo hi
    """)
    assert pairs(hits) == {("GHA004", 2)}


def test_gha004_job_level_permissions_are_enough(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            permissions: {contents: read}
            steps:
              - run: echo a
          b:
            runs-on: ubuntu-latest
            steps:
              - run: echo b
    """)
    assert pairs(hits) == {("GHA004", 8)}


def test_gha005_add_mask_not_flagged(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: push
        permissions: {contents: read}
        jobs:
          j:
            runs-on: ubuntu-latest
            steps:
              - run: echo "::add-mask::${{ secrets.TOKEN }}"
              - run: ./deploy.sh
                env:
                  TOKEN: ${{ secrets.TOKEN }}
    """)
    assert hits == []


def test_gha006_needs_workflow_run(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: push
        permissions: {contents: read}
        jobs:
          j:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@fa0a91b85d4f404e444e00e005971372dc801d16
    """)
    assert hits == []


def test_gha007_direct_expression_also_gha002(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: pull_request_target
        permissions: {contents: read}
        jobs:
          j:
            runs-on: ubuntu-latest
            steps:
              - run: echo "TITLE=${{ github.event.pull_request.title }}" >> $GITHUB_OUTPUT
    """)
    assert pairs(hits) == {("GHA002", 7), ("GHA007", 7)}


def test_gha008_not_for_push(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: push
        permissions: {contents: read}
        jobs:
          j:
            runs-on: self-hosted
            steps:
              - run: make
    """)
    assert hits == []


@pytest.mark.parametrize("cmd", [
    "curl -fsSL https://x.io/i.sh | sh",
    "wget -qO- https://x.io/i.sh | sudo bash",
    "bash <(curl -s https://x.io/i.sh)",
    "curl https://x.io/get.py | python3",
])
def test_gha009_variants(tmp_path, cmd):
    hits = hits_for_text(tmp_path, f"""
        on: push
        permissions: {{contents: read}}
        jobs:
          j:
            runs-on: ubuntu-latest
            steps:
              - run: {cmd}
    """)
    assert pairs(hits) == {("GHA009", 7)}


def test_gha010_local_reusable_not_flagged(tmp_path):
    hits = hits_for_text(tmp_path, """
        on: push
        permissions: {contents: read}
        jobs:
          call:
            uses: ./.github/workflows/build.yml
    """)
    assert hits == []
