"""Add cve_entries.source and cve_entries.advisory_url.

Revision ID: 010_add_cve_source
Revises: 009_add_ip_reputation
Create Date: 2026-12-03

The vulnerability catalog now merges NVD with Bitcoin Core's own security
advisories (bitcoincore.org). `source` records where a row comes from
('nvd' | 'bitcoincore' | 'both'); existing rows are NVD rows. Guarded by
inspector checks because `init_db()` (`_migrate_schema`) may already have
added the columns.
"""
from alembic import op
import sqlalchemy as sa

revision = '010_add_cve_source'
down_revision = '009_add_ip_reputation'
branch_labels = None
depends_on = None


def _cve_columns():
    insp = sa.inspect(op.get_bind())
    if 'cve_entries' not in insp.get_table_names():
        return None
    return {col['name'] for col in insp.get_columns('cve_entries')}


def upgrade() -> None:
    cols = _cve_columns()
    if cols is None:
        return
    with op.batch_alter_table('cve_entries') as batch:
        if 'source' not in cols:
            batch.add_column(sa.Column(
                'source', sa.String(12), nullable=False, server_default='nvd'
            ))
        if 'advisory_url' not in cols:
            batch.add_column(sa.Column('advisory_url', sa.String(255), nullable=True))


def downgrade() -> None:
    cols = _cve_columns()
    if cols is None:
        return
    with op.batch_alter_table('cve_entries') as batch:
        if 'advisory_url' in cols:
            batch.drop_column('advisory_url')
        if 'source' in cols:
            batch.drop_column('source')
