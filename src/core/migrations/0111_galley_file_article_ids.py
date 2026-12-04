from django.db import migrations


def set_galley_file_article_ids(apps, schema_editor):
    # Galleys made before 1.5.6 saved their file without an article id.
    Galley = apps.get_model("core", "Galley")
    File = apps.get_model("core", "File")
    galleys = Galley.objects.filter(
        article__isnull=False,
        file__article_id__isnull=True,
    ).values_list("file_id", "article_id")
    for file_id, article_id in galleys:
        File.objects.filter(pk=file_id, article_id__isnull=True).update(
            article_id=article_id,
        )


class Migration(migrations.Migration):
    dependencies = [
        ("core", "0110_one_click_review_on_by_default"),
    ]

    operations = [
        migrations.RunPython(
            set_galley_file_article_ids,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
