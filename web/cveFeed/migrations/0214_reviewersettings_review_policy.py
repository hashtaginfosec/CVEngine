"""The operator's review policy (``ReviewerSettings.review_policy``, cvengine.ai_prompts.with_policies, docs/AI-REVIEWER.md "Review policies").

One text column with a database default of '': metadata only, no row is rewritten, and an empty policy leaves every prompt as it was. Going
back leaves the column as it is; the previous release ignores it.
"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """The review policy column of the AI reviewer settings."""

    dependencies = [('cveFeed', '0213_cvematch_diff_state')]

    operations = [
        migrations.AddField(
            model_name='reviewersettings',
            name='review_policy',
            field=models.TextField(blank=True, db_default='', default=''),
        ),
    ]
