"""Node implementation: nodes.client (core / knots / btcd / bcoin / other).

Revision ID: 014_add_node_client
Revises: 013_add_addr_gossip
Create Date: 2026-12-15

Issue #132: Knots was counted as Core. The implementation is derived from the
P2P user-agent (node_identity.client_family) by the importers; existing rows
are filled by `db-reclassify`. Guarded by inspector checks for parity with
init_db().
"""
from alembic import op
import sqlalchemy as sa

revision = '014_add_node_client'
down_revision = '013_add_addr_gossip'
branch_labels = None
depends_on = None


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    columns = {c['name'] for c in insp.get_columns('nodes')}
    if 'client' not in columns:
        with op.batch_alter_table('nodes') as batch:
            batch.add_column(sa.Column('client', sa.String(16), nullable=True))
    indexes = {i['name'] for i in insp.get_indexes('nodes')}
    if 'ix_nodes_client' not in indexes:
        op.create_index('ix_nodes_client', 'nodes', ['client'])


def downgrade() -> None:
    insp = sa.inspect(op.get_bind())
    indexes = {i['name'] for i in insp.get_indexes('nodes')}
    if 'ix_nodes_client' in indexes:
        op.drop_index('ix_nodes_client', table_name='nodes')
    columns = {c['name'] for c in insp.get_columns('nodes')}
    if 'client' in columns:
        with op.batch_alter_table('nodes') as batch:
            batch.drop_column('client')
