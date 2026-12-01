from django.test import TestCase

from security import logic
from utils.testing import helpers


class RoleHierarchyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        helpers.create_roles(["editor", "author", "journal-manager", "section-editor"])
        cls.superuser = helpers.create_user(
            "hierarchy-super@example.org", is_superuser=True, is_staff=True
        )
        cls.other_superuser = helpers.create_user(
            "hierarchy-super-two@example.org", is_superuser=True, is_staff=True
        )
        cls.staff = helpers.create_user("hierarchy-staff@example.org", is_staff=True)
        cls.other_staff = helpers.create_user(
            "hierarchy-staff-two@example.org", is_staff=True
        )
        cls.manager = helpers.create_user(
            "hierarchy-manager@example.org",
            roles=["journal-manager"],
            journal=cls.journal_one,
        )
        cls.editor = helpers.create_user(
            "hierarchy-editor@example.org", roles=["editor"], journal=cls.journal_one
        )
        cls.other_editor = helpers.create_user(
            "hierarchy-editor-two@example.org",
            roles=["editor"],
            journal=cls.journal_one,
        )
        cls.author = helpers.create_user(
            "hierarchy-author@example.org", roles=["author"], journal=cls.journal_one
        )
        cls.manager_elsewhere = helpers.create_user(
            "hierarchy-elsewhere@example.org",
            roles=["author"],
            journal=cls.journal_one,
        )
        cls.manager_elsewhere.add_account_role("journal-manager", cls.journal_two)
        cls.editor_elsewhere = helpers.create_user(
            "hierarchy-editor-elsewhere@example.org",
            roles=["author"],
            journal=cls.journal_one,
        )
        cls.editor_elsewhere.add_account_role("editor", cls.journal_two)
        cls.section_editor = helpers.create_user(
            "hierarchy-section-editor@example.org",
            roles=["section-editor"],
            journal=cls.journal_one,
        )
        cls.section_editor_elsewhere = helpers.create_user(
            "hierarchy-section-editor-elsewhere@example.org",
            roles=["author"],
            journal=cls.journal_one,
        )
        cls.section_editor_elsewhere.add_account_role("section-editor", cls.journal_two)
        cls.repository_manager = helpers.create_user(
            "hierarchy-repo-manager@example.org",
            roles=["author"],
            journal=cls.journal_one,
        )
        cls.repository, _ = helpers.create_repository(
            cls.press, [cls.repository_manager], [], domain="hierarchy-repo.example.org"
        )

    def check(self, me, them):
        return logic.check_hierarchy(me, them, self.journal_one)

    def test_superuser_can_act_on_superuser(self):
        self.assertTrue(self.check(self.superuser, self.other_superuser))

    def test_staff_cannot_act_on_superuser(self):
        self.assertFalse(self.check(self.staff, self.superuser))

    def test_staff_can_act_on_staff(self):
        self.assertTrue(self.check(self.staff, self.other_staff))

    def test_manager_cannot_act_on_staff(self):
        self.assertFalse(self.check(self.manager, self.staff))

    def test_editor_cannot_act_on_manager(self):
        self.assertFalse(self.check(self.editor, self.manager))

    def test_editor_can_act_on_editor(self):
        self.assertTrue(self.check(self.editor, self.other_editor))

    def test_editor_can_act_on_author(self):
        self.assertTrue(self.check(self.editor, self.author))

    def test_editor_cannot_act_on_manager_of_another_journal(self):
        self.assertFalse(self.check(self.editor, self.manager_elsewhere))

    def test_editor_cannot_act_on_editor_of_another_journal(self):
        self.assertFalse(self.check(self.editor, self.editor_elsewhere))

    def test_manager_cannot_act_on_editor_of_another_journal(self):
        self.assertFalse(self.check(self.manager, self.editor_elsewhere))

    def test_editor_of_both_journals_can_act_on_editor_elsewhere(self):
        self.editor.add_account_role("editor", self.journal_two)
        self.assertTrue(self.check(self.editor, self.editor_elsewhere))

    def test_staff_can_act_on_editor_of_another_journal(self):
        self.assertTrue(self.check(self.staff, self.editor_elsewhere))

    def test_editor_can_act_on_section_editor(self):
        self.assertTrue(self.check(self.editor, self.section_editor))

    def test_editor_cannot_act_on_section_editor_of_another_journal(self):
        self.assertFalse(self.check(self.editor, self.section_editor_elsewhere))

    def test_editor_cannot_act_on_repository_manager(self):
        self.assertFalse(self.check(self.editor, self.repository_manager))

    def test_manager_cannot_act_on_repository_manager(self):
        self.assertFalse(self.check(self.manager, self.repository_manager))

    def test_staff_can_act_on_repository_manager(self):
        self.assertTrue(self.check(self.staff, self.repository_manager))

    def test_section_editor_cannot_grant_editor(self):
        self.assertFalse(
            logic.can_grant_role(self.section_editor, "editor", self.journal_one)
        )

    def test_editor_role_elsewhere_does_not_count(self):
        self.assertFalse(
            logic.check_hierarchy(self.editor, self.other_editor, self.journal_two)
        )

    def test_editor_can_grant_editor(self):
        self.assertTrue(logic.can_grant_role(self.editor, "editor", self.journal_one))

    def test_editor_cannot_grant_manager(self):
        self.assertFalse(
            logic.can_grant_role(self.editor, "journal-manager", self.journal_one)
        )

    def test_manager_can_grant_manager(self):
        self.assertTrue(
            logic.can_grant_role(self.manager, "journal-manager", self.journal_one)
        )

    def test_manager_cannot_grant_manager_on_another_journal(self):
        self.assertFalse(
            logic.can_grant_role(self.manager, "journal-manager", self.journal_two)
        )
