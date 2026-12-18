"""CVE fix-release date: cve_entries.fix_released.

Revision ID: 015_add_cve_fix_released
Revises: 014_add_node_client
Create Date: 2026-12-16

Issue #80: the date a Bitcoin Core release first shipped the fix, parsed from
the advisory's timeline or prose. It is drawn as a second marker on the CVE
exposure chart. Filled by the next advisory refresh (part of the NVD
refresh); NVD-only rows keep NULL. Guarded by inspector checks for parity
with init_db().
"""
from alembic import op
import sqlalchemy as sa

revision = '015_add_cve_fix_released'
down_revision = '014_add_node_client'
branch_labels = None
depends_on = None


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    columns = {c['name'] for c in insp.get_columns('cve_entries')}
    if 'fix_released' not in columns:
        with op.batch_alter_table('cve_entries') as batch:
            batch.add_column(sa.Column('fix_released', sa.Date(), nullable=True))


def downgrade() -> None:
    insp = sa.inspect(op.get_bind())
    columns = {c['name'] for c in insp.get_columns('cve_entries')}
    if 'fix_released' in columns:
        with op.batch_alter_table('cve_entries') as batch:
            batch.drop_column('fix_released')
