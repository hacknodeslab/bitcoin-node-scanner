"""Peer sightings: overlay addresses, reachability and per-source sightings.

Revision ID: 011_add_peer_sightings
Revises: 010_add_cve_source
Create Date: 2026-12-04

openspec peer-observer-altbitnodes-merge:
- nodes.ip widened to 100 chars (onion v3 is 62, I2P b32 is 60);
- nodes.network (ipv4|ipv6|onion|i2p|cjdns), backfilled from ip;
- nodes.last_reachable_at, nodes.shodan_checked_at, nodes.banner_seen_at;
- node_sightings: one row per (node, source).

Guarded by inspector checks because `init_db()` (`_migrate_schema`) may already
have applied the same additive changes. The downgrade drops the new table and
columns; it cannot shrink `ip` back while overlay rows exist, so restoring the
pre-import backup is the real rollback.
"""
from alembic import op
import sqlalchemy as sa

revision = '011_add_peer_sightings'
down_revision = '010_add_cve_source'
branch_labels = None
depends_on = None

NETWORK_BACKFILL = (
    "UPDATE nodes SET network = CASE "
    "WHEN lower(ip) LIKE '%.onion' THEN 'onion' "
    "WHEN lower(ip) LIKE '%.i2p' THEN 'i2p' "
    "WHEN ip LIKE '%:%' AND lower(ip) LIKE 'fc%' THEN 'cjdns' "
    "WHEN ip LIKE '%:%' THEN 'ipv6' "
    "ELSE 'ipv4' END "
    "WHERE network IS NULL"
)


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    tables = insp.get_table_names()
    if 'nodes' not in tables:
        return
    cols = {c['name']: c for c in insp.get_columns('nodes')}
    indexes = {i['name'] for i in insp.get_indexes('nodes')}

    if bind.dialect.name != 'sqlite':
        length = getattr(cols['ip']['type'], 'length', None)
        if length is not None and length < 100:
            op.alter_column('nodes', 'ip', type_=sa.String(100), existing_nullable=False)

    with op.batch_alter_table('nodes') as batch:
        if 'network' not in cols:
            batch.add_column(sa.Column('network', sa.String(8), nullable=True))
        if 'last_reachable_at' not in cols:
            batch.add_column(sa.Column('last_reachable_at', sa.DateTime(), nullable=True))
        if 'shodan_checked_at' not in cols:
            batch.add_column(sa.Column('shodan_checked_at', sa.DateTime(), nullable=True))
        if 'banner_seen_at' not in cols:
            batch.add_column(sa.Column('banner_seen_at', sa.DateTime(), nullable=True))
    op.execute(NETWORK_BACKFILL)
    if 'idx_nodes_network' not in indexes:
        op.create_index('idx_nodes_network', 'nodes', ['network'])
    if 'idx_nodes_last_reachable_at' not in indexes:
        op.create_index('idx_nodes_last_reachable_at', 'nodes', ['last_reachable_at'])

    if 'node_sightings' not in tables:
        op.create_table(
            'node_sightings',
            sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column('node_id', sa.Integer(),
                      sa.ForeignKey('nodes.id', ondelete='CASCADE'), nullable=False),
            sa.Column('source', sa.String(40), nullable=False),
            sa.Column('first_seen', sa.DateTime(), nullable=False),
            sa.Column('last_seen', sa.DateTime(), nullable=False),
            sa.Column('user_agent', sa.String(255), nullable=True),
            sa.Column('protocol_version', sa.Integer(), nullable=True),
            sa.Column('services', sa.String(50), nullable=True),
            sa.Column('height', sa.Integer(), nullable=True),
        )
        op.create_index('uq_node_sightings_node_source', 'node_sightings',
                        ['node_id', 'source'], unique=True)
        op.create_index('idx_node_sightings_source', 'node_sightings', ['source'])


def downgrade() -> None:
    insp = sa.inspect(op.get_bind())
    if 'node_sightings' in insp.get_table_names():
        op.drop_table('node_sightings')
    cols = {c['name'] for c in insp.get_columns('nodes')}
    indexes = {i['name'] for i in insp.get_indexes('nodes')}
    for name in ('idx_nodes_network', 'idx_nodes_last_reachable_at'):
        if name in indexes:
            op.drop_index(name, table_name='nodes')
    with op.batch_alter_table('nodes') as batch:
        for name in ('network', 'last_reachable_at', 'shodan_checked_at', 'banner_seen_at'):
            if name in cols:
                batch.drop_column(name)
