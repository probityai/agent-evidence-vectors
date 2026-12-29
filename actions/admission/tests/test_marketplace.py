"""Check the root Action's public metadata before a release tag freezes it."""

from pathlib import Path

import yaml


class TestMarketplaceDescription:
    """Keep the release editor able to validate the Action for Marketplace."""

    class TestPassingCases:
        def test_root_description_fits_marketplace(self) -> None:
            """GitHub's release editor requires fewer than 125 characters."""
            action = Path(__file__).resolve().parents[3] / "action.yml"
            metadata = yaml.safe_load(action.read_text(encoding="utf-8"))
            description = metadata["description"]
            assert isinstance(description, str) and description.strip()
            assert len(description) < 125, "Marketplace limit exceeded"
