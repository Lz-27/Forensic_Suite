"""Composition root del núcleo y del escritorio."""

from __future__ import annotations

from pathlib import Path

import pytest
from forensic_core.composition_root import CoreContainer, build_core_container
from forensic_core.config import Settings
from forensic_core.observability.events import CoreEvent

pytestmark = pytest.mark.unit


def test_core_container_builds_dependencies(isolated_settings: Settings) -> None:
    container = build_core_container(isolated_settings, configure_logs=False)
    assert container.settings is isolated_settings
    assert container.database.path == isolated_settings.resolved_db_path
    assert container.event_bus.handler_count() == 0
    assert container.clock.now().tzinfo is not None
    container.close()


def test_core_container_context_manager_clears_subscriptions(
    isolated_settings: Settings,
) -> None:
    with build_core_container(isolated_settings, configure_logs=False) as container:
        container.event_bus.subscribe(CoreEvent, lambda _event: None)
        assert container.event_bus.handler_count() == 1
    assert container.event_bus.handler_count() == 0


def test_database_integrity_check_on_new_file(isolated_settings: Settings) -> None:
    container = CoreContainer.build(isolated_settings, configure_logs=False)
    assert container.database.integrity_check() is True
    with container.database.connect() as conn:
        conn.execute("CREATE TABLE demo (id INTEGER PRIMARY KEY)")
        conn.commit()
    assert container.database.integrity_check() is True
    assert Path(container.database.path).exists()
