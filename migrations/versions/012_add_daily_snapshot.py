"""Daily aggregate snapshots for time series.

Revision ID: 012_daily_snapshot
Revises: 011_add_peer_sightings
Create Date: 2026-12-05

openspec add-aggregated-time-series:
- daily_snapshot: one aggregate row per UTC day (no per-IP data, per
  docs/data-policy.md). Typed counters + payload_json with the raw maps
  (version distribution, ASN/country top-10).

New table only; `init_db()` (`create_all`) creates it for SQLite-first setups,
so `_migrate_schema` needs no mirror. Guarded by inspector checks so re-runs
are safe.
"""
from alembic import op
import sqlalchemy as sa

revision = '012_daily_snapshot'
down_revision = '011_add_peer_sightings'
branch_labels = None
depends_on = None


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    if 'daily_snapshot' in insp.get_table_names():
        return
    op.create_table(
        'daily_snapshot',
        sa.Column('date', sa.String(10), primary_key=True),  # YYYY-MM-DD (UTC)
        sa.Column('nodes_total', sa.Integer(), nullable=False, default=0),
        sa.Column('fresh_7d', sa.Integer(), nullable=False, default=0),
        sa.Column('reachable_48h', sa.Integer(), nullable=False, default=0),
        sa.Column('net_ipv4', sa.Integer(), nullable=False, default=0),
        sa.Column('net_ipv6', sa.Integer(), nullable=False, default=0),
        sa.Column('net_onion', sa.Integer(), nullable=False, default=0),
        sa.Column('net_i2p', sa.Integer(), nullable=False, default=0),
        sa.Column('net_cjdns', sa.Integer(), nullable=False, default=0),
        sa.Column('risk_critical', sa.Integer(), nullable=False, default=0),
        sa.Column('risk_high', sa.Integer(), nullable=False, default=0),
        sa.Column('risk_medium', sa.Integer(), nullable=False, default=0),
        sa.Column('risk_low', sa.Integer(), nullable=False, default=0),
        sa.Column('vulnerable_count', sa.Integer(), nullable=False, default=0),
        sa.Column('rpc_verified_count', sa.Integer(), nullable=False, default=0),
        sa.Column('dev_version_count', sa.Integer(), nullable=False, default=0),
        sa.Column('blocklisted_count', sa.Integer(), nullable=False, default=0),
        sa.Column('churn_new', sa.Integer(), nullable=False, default=0),
        # Raw maps: version_dist over reachable nodes, asn_top10, country_top10,
        # reachable delta vs previous snapshot. Shapes evolve without migrations.
        sa.Column('payload_json', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
    )


def downgrade() -> None:
    insp = sa.inspect(op.get_bind())
    if 'daily_snapshot' in insp.get_table_names():
        op.drop_table('daily_snapshot')
