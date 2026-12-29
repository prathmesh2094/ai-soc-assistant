"""baseline existing SOC database schema

Revision ID: 001_baseline
Revises:
Create Date: 2026-12-27 20:08:47.789367

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '001_baseline'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the existing SOC database schema."""

    op.create_table(
        "security_events",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("timestamp", sa.DateTime()),
        sa.Column("source_ip", sa.String()),
        sa.Column("destination_asset", sa.String()),
        sa.Column("failed_logins", sa.Integer()),
        sa.Column("bytes_transferred", sa.Integer()),
        sa.Column("severity", sa.Integer()),
        sa.Column("ml_class", sa.Integer()),
        sa.Column("ml_confidence", sa.String()),
        sa.Column("raw_payload", sa.String()),
    )
        # 2. Create incidents table
    op.create_table(
        "incidents",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("source_ip", sa.String()),
        sa.Column("destination_asset", sa.String()),
        sa.Column("status", sa.String()),
        sa.Column("investigation_status", sa.String()),
        sa.Column("investigation_error", sa.String()),
        sa.Column("created_at", sa.DateTime()),
        sa.Column("last_updated", sa.DateTime()),
    )

     # 3. Create incident-event mapping table
    op.create_table(
        "incident_events",
        sa.Column( "id", sa.String(), primary_key=True, ),
        sa.Column( "incident_id", sa.String(), sa.ForeignKey("incidents.id"),),
        sa.Column("event_id", sa.String(), sa.ForeignKey("security_events.id"),),
    )

    # 4. Create investigation reports table
    op.create_table(
        "investigation_reports",
        sa.Column( "id", sa.String(), primary_key=True, ),
        sa.Column( "incident_id", sa.String(), sa.ForeignKey("incidents.id"), ),
        sa.Column("report_json", sa.String()),
        sa.Column("generated_at", sa.DateTime()),
    )


def downgrade() -> None:
    """Prevent accidental deletion of existing SOC tables."""

    raise RuntimeError(
        "Downgrading below the baseline is disabled "
        "to protect existing SOC data."
    )
