"""Addr gossip: aggregated ADDR/ADDRV2 observations from peer-observer.

Revision ID: 013_add_addr_gossip
Revises: 012_daily_snapshot
Create Date: 2026-12-10

openspec addr-gossip-export: dedicated table for gossiped addresses seen in
ADDR/ADDRV2 messages on peer-observer node01. Kept separate from nodes because
these addresses are mostly unreachable gossip; never joined into nodes.
One row per (address, port, services, source, day): each daily S3 export is a
full snapshot of its day, so re-importing a file upserts in place and is
idempotent by construction (no watermark table needed). `services` is NOT NULL
with '' default so the unique tuple works on SQLite (NULLs would otherwise
never conflict).

Guarded by inspector checks for parity with init_db().
"""
from alembic import op
import sqlalchemy as sa

revision = '013_add_addr_gossip'
down_revision = '012_daily_snapshot'
branch_labels = None
depends_on = None


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    if 'addr_gossip_observations' in insp.get_table_names():
        return
    op.create_table(
        'addr_gossip_observations',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('address', sa.String(100), nullable=False),
        sa.Column('port', sa.Integer(), nullable=False),
        sa.Column('services', sa.String(50), nullable=False, server_default=''),
        sa.Column('day', sa.String(10), nullable=False),  # YYYY-MM-DD UTC of the export
        sa.Column('first_seen', sa.DateTime(), nullable=False),
        sa.Column('last_seen', sa.DateTime(), nullable=False),
        sa.Column('times_seen', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('source', sa.String(40), nullable=False),
    )
    op.create_index('uq_addr_gossip_tuple', 'addr_gossip_observations',
                    ['address', 'port', 'services', 'source', 'day'], unique=True)
    op.create_index('idx_addr_gossip_port', 'addr_gossip_observations', ['port'])
    op.create_index('idx_addr_gossip_last_seen', 'addr_gossip_observations', ['last_seen'])


def downgrade() -> None:
    insp = sa.inspect(op.get_bind())
    if 'addr_gossip_observations' in insp.get_table_names():
        op.drop_table('addr_gossip_observations')
