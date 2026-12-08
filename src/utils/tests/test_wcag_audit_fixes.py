__copyright__ = "Copyright 2026 Birkbeck, University of London"
__author__ = "Open Library of Humanities"
__license__ = "AGPL v3"
__maintainer__ = "Open Library of Humanities"

import os

from django.conf import settings
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import translation
from django.utils.html import escape

from core.templatetags.alt_text import cover_alt
from utils.shared import clear_cache
from utils.testing import helpers


class TargetSizeCssTests(SimpleTestCase):
    def test_material_menu_button_is_at_least_24px_wide(self):
        css = helpers.read_theme_asset("material", "assets/mat.css")
        self.assertIn(
            "nav a.sidenav-trigger {\n    padding-left: 12px;\n    margin-left: 6px;\n}",
            css,
        )

    def test_clarity_footer_link_rows_do_not_overlap(self):
        css = helpers.read_theme_asset("clarity", "assets/css/clarity.css")
        self.assertIn(
            ".site-footer .list-inline-item a {\n  margin-block: 0;\n}",
            css,
        )

    def test_clarity_press_footer_links_get_half_the_row(self):
        template = helpers.read_theme_asset(
            "clarity",
            "templates/elements/press_footer.html",
        )
        self.assertIn('<div class="col-md-6 text-right">', template)
        self.assertNotIn("col-md-5", template)


class ProhibitedAriaTests(SimpleTestCase):
    def test_no_theme_puts_aria_label_on_a_span(self):
        for theme in ["OLH", "clean", "clarity", "material"]:
            templates = os.path.join(settings.BASE_DIR, "themes", theme, "templates")
            for root, _dirs, files in os.walk(templates):
                for name in files:
                    path = os.path.join(root, name)
                    with open(path, encoding="utf-8") as template:
                        source = template.read()
                    with self.subTest(template=path):
                        self.assertNotRegex(source, r"<span[^>]*aria-label")

    def test_issue_links_keep_their_visible_title_as_the_name(self):
        for theme in ["clean", "clarity", "material"]:
            template = helpers.read_theme_asset(
                theme, "templates/elements/article_listing.html"
            )
            with self.subTest(theme=theme):
                self.assertNotIn(
                    'aria-hidden="true">{{ article.issue_title }}', template
                )
                self.assertIn("{{ article.issue_title }}", template)

    def test_clarity_carousel_has_a_role_for_its_label(self):
        template = helpers.read_theme_asset(
            "clarity",
            "templates/journal/homepage_elements/carousel.html",
        )
        self.assertIn(
            '<div class="carousel-inner" role="region" aria-roledescription="carousel"'
            ' aria-label="News and article carousel">',
            template,
        )


class ContrastCssTests(SimpleTestCase):
    def test_olh_foundation_palette_is_set_before_foundation(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/app.scss")
        palette = scss.index("  primary: #1373b3,\n  secondary: #767676,")
        self.assertLess(palette, scss.index("@import 'foundation';"))

    def test_olh_default_link_colours_meet_contrast(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/_variables.scss")
        for variable in ["link-color", "toc-link-color", "primary-light-color"]:
            with self.subTest(variable=variable):
                self.assertIn(f"${variable}: #1373b3 !default;", scss)
        self.assertGreaterEqual(helpers.contrast_ratio("#1373b3", "#ffffff"), 4.5)

    def test_olh_text_on_the_dark_primary_colour_meets_contrast(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/_variables.scss")
        self.assertIn("$primary-dark-color: #062657 !default;", scss)
        self.assertIn("$primary-on-dark-color: #2199e8 !default;", scss)
        self.assertGreaterEqual(helpers.contrast_ratio("#2199e8", "#062657"), 4.5)

    def test_olh_dark_backgrounds_use_the_on_dark_colour(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/app.scss")
        for rule in [
            "  @extend .white-text;\n\n  a {\n    color: var(--primary-on-dark-color);\n  }\n}",
            "table tr.active td {\n  background-color: var(--primary-dark-color);\n"
            "  color: var(--primary-on-dark-color);",
            ".orbit-caption{\n  color: var(--primary-on-dark-color);",
        ]:
            with self.subTest(rule=rule):
                self.assertIn(rule, scss)

    def test_material_overrides_materialize_default_colours(self):
        css = helpers.read_theme_asset("material", "assets/mat.css")
        for rule in [
            "a {\n  color: #0272a9;\n}",
            ".btn, .btn-small, .btn-large {\n  background-color: #1d7e75;\n}",
            ".collection .collection-item.active {\n  background-color: #1d7e75;\n}",
            "label,\n.input-field > label {\n  color: #767676;\n}",
        ]:
            with self.subTest(rule=rule):
                self.assertIn(rule, css)


class FollowupFixTests(SimpleTestCase):
    def test_clean_external_text_links_keep_their_underline(self):
        css = helpers.read_theme_asset("clean", "assets/css/clean.css")
        self.assertIn("main a:has(.fa):not(:has(.fa-external-link)) {", css)
        self.assertNotIn("main a:has(.fa) {", css)

    def test_material_journal_card_images_are_decorative_without_alt_text(self):
        template = helpers.read_theme_asset(
            "material",
            "templates/journal/homepage_elements/journals.html",
        )
        # No default, so the image is decorative until alt text is set.
        self.assertIn(
            "{% get_alt_text file_path=current_journal.default_cover_image "
            "as cover_alt_text %}",
            template,
        )
        self.assertIn('alt="{{ cover_alt_text }}"', template)

    def test_outline_primary_buttons_use_the_theme_primary(self):
        clean = helpers.read_theme_asset("clean", "assets/css/clean.css")
        self.assertIn(".btn-outline-primary {\n    color: #1C304A;", clean)
        self.assertGreaterEqual(helpers.contrast_ratio("#1C304A", "#ffffff"), 4.5)
        clarity = helpers.read_theme_asset("clarity", "assets/css/clarity.css")
        self.assertIn(
            ".btn-outline-primary {\n  color: var(--btn-primary-bg);", clarity
        )

    def test_material_download_links_are_24px_apart(self):
        css = helpers.read_theme_asset("material", "assets/mat.css")
        self.assertIn(
            ".article-downloads a {\n  display: inline-block;\n"
            "  min-height: 24px;\n  line-height: 24px;\n}",
            css,
        )
        template = helpers.read_theme_asset(
            "material", "templates/journal/article.html"
        )
        self.assertEqual(template.count('<ul class="article-downloads">'), 2)


class RepositoryFixTests(SimpleTestCase):
    def test_material_repository_logo_has_alt_text(self):
        template = helpers.read_theme_asset("material", "templates/repository/nav.html")
        self.assertIn(
            "{% get_alt_text file_path=request.repository.logo "
            "default=request.repository.name|logo_alt as logo_alt_text %}",
            template,
        )
        self.assertIn('class="responsive-img" alt="{{ logo_alt_text }}"', template)

    def test_preprint_pdf_frames_have_titles(self):
        for theme, path, title in [
            ("OLH", "templates/repository/preprint.html", "version.display_title"),
            ("material", "templates/repository/preprint.html", "version.display_title"),
            ("material", "templates/preprints/article.html", "article.title"),
        ]:
            template = helpers.read_theme_asset(theme, path)
            with self.subTest(theme=theme, path=path):
                self.assertIn(f'title="{{{{ {title}|striptags }}}} PDF"', template)

    def test_olh_subheader_meets_contrast(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/app.scss")
        self.assertIn(".subheader {\n  color: #707070;\n}", scss)
        self.assertGreaterEqual(helpers.contrast_ratio("#707070", "#fefefe"), 4.5)

    def test_repository_links_have_24px_targets(self):
        template = helpers.read_theme_asset("OLH", "templates/repository/preprint.html")
        self.assertIn('<ul class="preprint-versions">', template)
        olh = helpers.read_theme_asset("OLH", "assets/scss/app.scss")
        self.assertIn(".preprint-versions a {\n  display: inline-block;", olh)
        clean = helpers.read_theme_asset("clean", "assets/css/clean.css")
        self.assertIn(".preprint-versions a,\n.pagination-block .pagination a {", clean)
        self.assertIn("  min-width: 24px;\n  margin-inline: 0;", clean)


class FullSweepFixTests(SimpleTestCase):
    def test_material_collection_titles_are_keyboard_scrollable(self):
        template = helpers.read_theme_asset(
            "material", "templates/journal/collections.html"
        )
        self.assertIn(
            '<div class="material-banner-heading" tabindex="0" role="region"'
            ' aria-labelledby="collection-{{ collection.id }}">',
            template,
        )

    def test_contact_pages_skip_headings_for_nameless_contacts(self):
        for theme, path in [
            ("OLH", "templates/press/journal/contact.html"),
            ("OLH", "templates/journal/contact.html"),
            ("material", "templates/journal/contact.html"),
            ("clean", "templates/press/journal/contact.html"),
            ("clean", "templates/journal/contact.html"),
        ]:
            template = helpers.read_theme_asset(theme, path)
            with self.subTest(theme=theme, path=path):
                self.assertRegex(
                    template,
                    r"{% if contact.display_name %}\s*<h3[^>]*>{{ contact.display_name }}</h3>",
                )

    def test_olh_navigation_landmarks_have_distinct_labels(self):
        for path in [
            "templates/core/nav.html",
            "templates/press/nav.html",
            "templates/repository/nav.html",
        ]:
            with self.subTest(path=path):
                self.assertIn(
                    "<nav aria-label=\"{% trans 'Main' %}\">",
                    helpers.read_theme_asset("OLH", path),
                )
        carousel = helpers.read_theme_asset(
            "OLH", "templates/journal/homepage_elements/carousel.html"
        )
        self.assertNotIn("<nav", carousel)
        for label in ["Pause carousel", "Previous slide", "Next slide"]:
            with self.subTest(label=label):
                self.assertIn(f"aria-label=\"{{% trans '{label}' %}}\"", carousel)


class NonTextContrastCssTests(SimpleTestCase):
    def test_olh_form_controls_use_the_contrasting_border(self):
        variables = helpers.read_theme_asset("OLH", "assets/scss/_variables.scss")
        self.assertIn("$input-border-color: #8f8f8f !default;", variables)
        settings = helpers.read_theme_asset("OLH", "assets/scss/_settings.scss")
        self.assertIn("$input-border: 1px solid $input-border-color;", settings)
        self.assertIn(
            "$input-prefix-border: 1px solid $input-border-color;",
            settings,
        )

    def test_bootstrap_theme_form_controls_use_the_contrasting_border(self):
        for theme, path in [
            ("clean", "assets/css/clean.css"),
            ("clarity", "assets/css/clarity.css"),
        ]:
            with self.subTest(theme=theme):
                css = helpers.read_theme_asset(theme, path)
                self.assertIn(
                    ".form-control,\n.custom-select {\n  border-color: #8491a0;\n}",
                    css,
                )

    def test_material_field_underlines_use_the_contrasting_border(self):
        css = helpers.read_theme_asset("material", "assets/mat.css")
        self.assertIn(
            "textarea.materialize-textarea,\n"
            ".select-wrapper input.select-dropdown {\n"
            "  border-bottom-color: #949494;\n"
            "}",
            css,
        )


class OLHLayoutCssTests(SimpleTestCase):
    def test_olh_footer_list_items_are_inline(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/app.scss")
        self.assertIn(
            "footer .inline-list li {\n"
            "  @include breakpoint(medium) {\n"
            "    display: inline;\n"
            "  }\n"
            "}",
            scss,
        )

    def test_olh_sort_control_select_starts_from_zero_width(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/app.scss")
        self.assertIn(
            ".input-group.sort-control select.input-group-field {\n"
            "  flex: 1 1 0;\n"
            "  min-width: 5.5rem;\n"
            "}",
            scss,
        )


class ReflowCssTests(SimpleTestCase):
    def test_clarity_reading_bar_bleeds_only_to_the_narrow_gutter(self):
        css = helpers.read_theme_asset("clarity", "assets/css/clarity.css")
        self.assertIn(
            "  .reading-options-bar {\n"
            "    margin-inline: calc(-1 * var(--spacing-md));\n"
            "  }",
            css,
        )

    def test_olh_collections_page_clips_nested_row_gutters(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/app.scss")
        self.assertIn(".collections-page {\n    overflow-x: clip;\n}", scss)
        template = helpers.read_theme_asset(
            "OLH",
            "templates/journal/collections.html",
        )
        self.assertIn('<section id="content" class="collections-page">', template)


@override_settings(URL_CONFIG="domain")
class IssueLinkLabelTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.article_one = helpers.create_article(
            cls.journal_one,
            stage="Published",
        )
        cls.article_two = helpers.create_article(
            cls.journal_one,
            stage="Published",
        )
        cls.issue_one = helpers.create_issue(
            cls.journal_one,
            vol=1,
            number=1,
            articles=[cls.article_one],
        )
        cls.issue_two = helpers.create_issue(
            cls.journal_one,
            vol=1,
            number=2,
            articles=[cls.article_two],
        )
        cls.journal_one.current_issue = cls.issue_two
        cls.journal_one.save()
        cls.issue_one.cover_image = "cover_images/wcag-test-cover.png"
        cls.issue_one.save()

    def setUp(self):
        clear_cache()

    def test_material_issue_cover_link_falls_back_to_the_issue_title(self):
        response = self.client.get(
            reverse("journal_issues"),
            {"theme": "material"},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertContains(
            response,
            'src="/media/cover_images/wcag-test-cover.png"\n'
            f'                            alt="{escape(cover_alt(self.issue_one.display_title_a11y))}">',
        )
        self.assertNotContains(
            response, 'wcag-test-cover.png"\n                            alt="">'
        )

    def test_clean_current_issue_link_is_labelled_with_current_issue(self):
        response = self.client.get(
            reverse("journal_issues"),
            {"theme": "clean"},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertContains(
            response,
            f"aria-label='{self.issue_two.display_title_a11y} (1 items)'",
        )
        self.assertNotContains(response, "aria-label=' (")

    def test_material_issue_archive_links_are_labelled_with_their_own_issue(self):
        response = self.client.get(
            reverse("journal_issue", kwargs={"issue_id": self.issue_one.pk}),
            {"theme": "material"},
            SERVER_NAME=self.journal_one.domain,
        )
        for issue in [self.issue_one, self.issue_two]:
            self.assertContains(
                response,
                f"aria-label='{issue.display_title_a11y}'",
                count=1,
            )
        self.assertContains(response, '<div class="collection">')
        self.assertNotContains(response, '<ul class="collection">')


@override_settings(URL_CONFIG="domain")
class JournalLogoFallbackTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()

    def setUp(self):
        clear_cache()

    def test_fallback_logo_has_alt_text(self):
        for theme in ["OLH", "material"]:
            with self.subTest(theme=theme):
                response = self.client.get(
                    reverse("website_index"),
                    {"theme": theme},
                    SERVER_NAME=self.journal_one.domain,
                )
                self.assertContains(
                    response,
                    f'sample/janeway.png" alt="{self.journal_one.name}"',
                )


@override_settings(URL_CONFIG="domain")
class FooterPressLogoAltTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        helpers.create_press_thumbnail(cls.press)

    def setUp(self):
        clear_cache()

    def test_raster_press_logo_in_the_footer_has_alt_text(self):
        logo = f'src="{reverse("press_cover_download")}" alt="{self.press.name} logo"'
        for theme, domain in [
            ("clean", self.press.domain),
            ("clarity", self.press.domain),
            ("material", self.press.domain),
            ("clean", self.journal_one.domain),
            ("clarity", self.journal_one.domain),
        ]:
            with self.subTest(theme=theme, domain=domain):
                response = self.client.get(
                    reverse("website_index"),
                    {"theme": theme},
                    SERVER_NAME=domain,
                )
                self.assertContains(response, logo)
                self.assertNotContains(
                    response,
                    '<img src="/press/cover/" class="top-bar-image img-fluid">',
                )


@override_settings(URL_CONFIG="domain")
class MaterialPressLogoLinkNameTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        thumbnail = helpers.create_press_thumbnail(
            cls.press,
            filename="wcag-test-press-logo.svg",
            mime_type="image/svg+xml",
        )
        svg_path = os.path.join(
            settings.BASE_DIR, "files", "press", thumbnail.uuid_filename
        )
        os.makedirs(os.path.dirname(svg_path), exist_ok=True)
        with open(svg_path, "w", encoding="utf-8") as svg_file:
            svg_file.write('<svg xmlns="http://www.w3.org/2000/svg"></svg>')
        cls.addClassCleanup(os.remove, svg_path)

    def setUp(self):
        clear_cache()

    def test_material_press_logo_link_is_named_after_the_press(self):
        response = self.client.get(
            reverse("website_index"),
            {"theme": "material"},
            SERVER_NAME=self.press.domain,
        )
        # The SVG is wrapped in role="img", which names the link whatever
        # the uploaded file's own markup says.
        self.assertContains(
            response,
            f'<span role="img" aria-label="{self.press.name} logo">'
            '<svg xmlns="http://www.w3.org/2000/svg"></svg></span>',
            html=True,
        )


@override_settings(URL_CONFIG="domain")
class HomepageSearchBarLabelTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        helpers.create_homepage_element(
            cls.journal_one,
            "Search Bar",
            "core/homepage_elements/search_bar.html",
        )

    def setUp(self):
        clear_cache()

    def test_olh_search_bar_input_has_label(self):
        response = self.client.get(
            reverse("website_index"),
            {"theme": "OLH"},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertContains(response, 'id="homepage-search-label"')
        self.assertContains(response, 'aria-labelledby="homepage-search-label"')
        self.assertContains(response, 'id="homepage-search-input"')


@override_settings(URL_CONFIG="domain")
class PageLanguageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()

    def setUp(self):
        clear_cache()

    def test_olh_press_page_declares_its_language(self):
        response = self.client.get(
            reverse("website_index"),
            {"theme": "OLH"},
            SERVER_NAME=self.press.domain,
        )
        self.assertContains(response, '<html class="no-js" lang="en">')

    def test_olh_press_page_declares_the_active_language(self):
        self.addCleanup(translation.activate, settings.LANGUAGE_CODE)
        response = self.client.get(
            reverse("website_index"),
            {"theme": "OLH"},
            SERVER_NAME=self.press.domain,
            headers={"accept-language": "fr"},
        )
        self.assertContains(response, '<html class="no-js" lang="fr">')

    def test_journal_pages_declare_their_language(self):
        for theme, tag in [
            ("OLH", '<html class="no-js" lang="en">'),
            ("material", '<html lang="en">'),
        ]:
            with self.subTest(theme=theme):
                response = self.client.get(
                    reverse("website_index"),
                    {"theme": theme},
                    SERVER_NAME=self.journal_one.domain,
                )
                self.assertContains(response, tag)


@override_settings(URL_CONFIG="domain", CAPTCHA_TYPE="simple_math")
class CleanPressContactTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()

    def setUp(self):
        clear_cache()

    def test_clean_press_contact_uses_the_clean_grid(self):
        response = self.client.get(
            reverse("press_contact"),
            {"theme": "clean"},
            SERVER_NAME=self.press.domain,
        )
        self.assertContains(response, '<div class="col-md-8">')
        self.assertContains(response, "Press Representatives")
        self.assertNotContains(response, "large-8 columns")


@override_settings(URL_CONFIG="domain")
class ArticleFilterAccordionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()

    def setUp(self):
        clear_cache()

    def test_olh_filter_accordion_item_is_presentational(self):
        response = self.client.get(
            reverse("journal_articles"),
            {"theme": "OLH"},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertContains(
            response,
            '<li class="accordion-item" data-accordion-item role="presentation">',
        )


class GalleyScriptTemplateTests(SimpleTestCase):
    THEMES = ("OLH", "clarity", "clean", "material")
    PRINT_THEMES = ("OLH", "clarity", "clean")

    def read_template(self, relative_path):
        path = os.path.join(settings.BASE_DIR, "templates", relative_path)
        with open(path, encoding="utf-8") as template_file:
            return template_file.read()

    def read_static(self, relative_path):
        path = os.path.join(settings.BASE_DIR, "static", relative_path)
        with open(path, encoding="utf-8") as static_file:
            return static_file.read()

    def test_article_pages_use_the_shared_mathjax_and_scroll_scripts(self):
        for theme in self.THEMES:
            with self.subTest(theme=theme):
                template = helpers.read_theme_asset(
                    theme, "templates/journal/article.html"
                )
                self.assertIn('"common/elements/mathjax.html"', template)
                self.assertIn("common/js/scroll-regions.js", template)
                self.assertNotIn("mathjax/2.", template)

    def test_admin_templates_use_the_shared_mathjax(self):
        template = self.read_template("admin/core/base.html")
        self.assertIn('"common/elements/mathjax.html"', template)
        self.assertNotIn("mathjax/2.", template)

    def test_proofing_preview_loads_mathjax_once_from_the_admin_base(self):
        template = self.read_template("admin/proofing/preview/rendered.html")
        self.assertIn('{% extends "admin/core/base.html" %}', template)
        self.assertNotIn("mathjax", template.lower())

    def test_mathjax_formulas_keep_their_own_line_height(self):
        template = self.read_template("common/elements/mathjax.html")
        self.assertIn("mathjax/4.", template)
        self.assertIn("common/css/mathjax.css", template)
        self.assertNotIn("<style", template)
        css = self.read_static("common/css/mathjax.css")
        self.assertIn(
            "mjx-math,\nmjx-math * {\n    line-height: 0 !important;\n}",
            css,
        )

    def test_embedded_frames_keep_their_own_height(self):
        # An iframe has no intrinsic aspect ratio, so height: auto would
        # shrink an embedded player to 150px.
        css = helpers.read_theme_asset("clarity", "assets/css/clarity.css")
        self.assertIn(
            ".homepage-element-html iframe,\n.card-text iframe {\n  max-width: 100%;\n}",
            css,
        )
        print_css = self.read_static("common/css/print_view.css")
        self.assertIn("iframe {\n        max-width: 100%;\n    }", print_css)
        self.assertNotIn(
            "iframe {\n        max-width: 100%;\n        height: auto;", print_css
        )

    def test_tables_are_rechecked_when_they_change_size(self):
        path = os.path.join(
            settings.BASE_DIR, "static", "common", "js", "scroll-regions.js"
        )
        with open(path, encoding="utf-8") as script_file:
            script = script_file.read()
        self.assertIn("new ResizeObserver(scheduleUpdate)", script)
        self.assertIn("observer.observe(tables[i].firstElementChild)", script)
        self.assertIn("document.activeElement !== table", script)

    def test_focusable_tables_are_named_by_their_label(self):
        script = self.read_static("common/js/scroll-regions.js")
        self.assertIn("closest('.table-expansion')", script)
        self.assertIn("table.setAttribute('aria-labelledby', labelId)", script)

    def test_tab_stop_does_not_add_the_focus_margin_to_tables(self):
        for theme, rule in [
            (
                "clarity",
                "table.article-table[data-scroll-region] {\n  margin: 0 0 1rem;\n}",
            ),
            ("clean", "table.article-table[data-scroll-region] {\n  margin: 0;\n}"),
        ]:
            with self.subTest(theme=theme):
                css = helpers.read_theme_asset(theme, "assets/css/%s.css" % theme)
                self.assertIn(rule, css)

    def test_table_wrappers_leave_room_for_the_focus_ring(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/app.scss")
        self.assertIn(
            ".table-wrap {\n  overflow-x: scroll;\n  padding: var(--focus-ring-size, 4px);\n}",
            scss,
        )
        css = helpers.read_theme_asset("material", "assets/mat.css")
        self.assertIn(
            ".table-wrap {\n    overflow-x: auto;\n    padding: var(--focus-ring-size, 4px);\n}",
            css,
        )

    def test_print_views_scroll_wide_tables_on_screen(self):
        head = self.read_template("common/elements/journal/print_head.html")
        self.assertIn('name="viewport"', head)
        self.assertIn("common/css/print_view.css", head)
        self.assertNotIn("<style", head)
        self.assertIn("common/js/scroll-regions.js", head)
        print_css = self.read_static("common/css/print_view.css")
        self.assertIn("@media screen", print_css)
        self.assertIn(".table-expansion > table {\n        display: block;", print_css)
        self.assertNotIn("    table {", print_css)
        self.assertIn("overflow-x: auto;", print_css)
        for theme in self.PRINT_THEMES:
            with self.subTest(theme=theme):
                template = helpers.read_theme_asset(
                    theme, "templates/journal/print.html"
                )
                self.assertIn('"common/elements/journal/print_head.html"', template)


class EditorContentReflowTests(SimpleTestCase):
    """Editor images and media keep to the page width at 320px."""

    def test_material_news_cards_take_the_full_width_on_phones(self):
        template = helpers.read_theme_asset(
            "material", "templates/core/news/index.html"
        )
        self.assertNotIn('<div class="col m12">', template)
        self.assertIn('<div class="col s12 m12">', template)

    def test_material_card_and_homepage_media_keep_to_the_width(self):
        css = helpers.read_theme_asset("material", "assets/mat.css")
        self.assertIn(".card-content img,", css)
        self.assertIn(".homepage-element-html iframe {\n    max-width: 100%;\n}", css)

    def test_material_galley_media_keep_to_the_width(self):
        css = helpers.read_theme_asset("material", "assets/mat.css")
        self.assertIn(
            "#main_article video,\n#main_article iframe {\n    max-width: 100%;\n}", css
        )
        self.assertIn("#main_article video {\n    height: auto;\n}", css)

    def test_clean_news_summaries_and_galley_media_keep_to_the_width(self):
        css = helpers.read_theme_asset("clean", "assets/css/clean.css")
        self.assertIn("#main_article video,\n#main_article iframe,", css)
        self.assertIn(".news-summary img,", css)
        template = helpers.read_theme_asset("clean", "templates/core/news/index.html")
        self.assertIn('<div class="news-summary">', template)

    def test_clarity_news_summaries_keep_to_the_width(self):
        css = helpers.read_theme_asset("clarity", "assets/css/clarity.css")
        self.assertIn(".card-text img,", css)
        self.assertIn(".card-text iframe {\n  max-width: 100%;\n}", css)

    def test_clarity_only_frees_the_height_of_images_sized_by_both_attributes(self):
        css = helpers.read_theme_asset("clarity", "assets/css/clarity.css")
        self.assertIn("#main_article img[width][height],", css)
        self.assertNotIn(
            "#main_article video {\n  max-width: 100%;\n  height: auto;", css
        )
        self.assertNotIn(".card-text video {\n  max-width: 100%;\n  height: auto;", css)

    def test_olh_galley_media_keep_to_the_width(self):
        scss = helpers.read_theme_asset("OLH", "assets/scss/app.scss")
        self.assertIn(
            "#main_article video,\n#main_article iframe {\n  max-width: 100%;\n}", scss
        )
