"""Lesson quizzes and the training record."""
import csv
import io
import re
import unittest
from markupsafe import escape
from unittest.mock import patch

from tests import support

from app import models, quizzes
from app.routes import quizzes as quiz_routes
from app.signals import SIGNALS, TOPICS

HIDDEN = {chr(code) for code in [*range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2066, 0x206A), 0xFEFF]}


class QuizContent(unittest.TestCase):

    def test_every_topic_has_a_quiz(self):
        self.assertEqual({t.slug for t in quizzes.QUIZ_TOPICS}, {t.slug for t in TOPICS})

    def test_every_quiz_has_five_different_questions_with_one_right_answer(self):
        for topic in TOPICS:
            for seed in range(25):
                with self.subTest(topic=topic.slug, seed=seed):
                    questions = quizzes.build_quiz(topic.slug, seed)
                    self.assertEqual(len(questions), quizzes.QUESTIONS_PER_QUIZ)
                    self.assertEqual(len({q.key for q in questions}), len(questions))
                    for q in questions:
                        self.assertEqual(len(set(q.options)), 4)
                        self.assertTrue(0 <= q.answer < 4)

    def test_closely_related_signs_are_never_wrong_answers_for_each_other(self):
        for group in quizzes.RELATED:
            for key in group:
                self.assertIn(key, SIGNALS, "RELATED names a sign that doesn't exist")
        for topic in TOPICS:
            for seed in range(60):
                for q in quizzes.build_quiz(topic.slug, seed):
                    if not q.key.startswith("sign:"):
                        continue
                    key = q.key[len("sign:"):]
                    related = {SIGNALS[k].title for k in quizzes.related_to(key) if k != key}
                    with self.subTest(sign=key, seed=seed):
                        self.assertFalse(related & set(q.options))

    def test_scenarios_are_well_formed(self):
        for slug, scenarios in quizzes.SCENARIOS.items():
            self.assertGreaterEqual(len(scenarios), quizzes.SCENARIOS_PER_QUIZ)
            for s in scenarios:
                with self.subTest(prompt=s.prompt[:40]):
                    self.assertEqual(len(s.wrong), 3)
                    self.assertNotIn(s.correct, s.wrong)
                    for text in (s.prompt, s.correct, s.why, *s.wrong):
                        self.assertTrue(text.strip())
                        self.assertFalse(HIDDEN & set(text))

    def test_the_same_seed_gives_the_same_quiz(self):
        first = [(q.key, q.options) for q in quizzes.build_quiz("links", 42)]
        again = [(q.key, q.options) for q in quizzes.build_quiz("links", 42)]
        self.assertEqual(first, again)

    def test_pass_mark_is_four_of_five(self):
        self.assertEqual(quizzes.pass_mark(5), 4)


class TakingAQuiz(unittest.TestCase):

    def setUp(self):
        self.db = support.account()["db"]
        self.db.query(models.QuizAttempt).delete()
        self.db.commit()
        self.client = support.signed_in_client()

    def open_quiz(self, slug="links"):
        page = self.client.get(f"/lessons/quiz/{slug}").text
        token = re.search(r'name="token" value="([^"]+)"', page).group(1)
        data = quiz_routes._serializer().loads(token)
        return page, token, quizzes.build_quiz(slug, data["s"])

    def submit(self, token, answers, slug="links"):
        form = {"token": token, **{f"q{i}": str(a) for i, a in enumerate(answers)}}
        return self.client.post(f"/lessons/quiz/{slug}", data=form, headers=support.ORIGIN)

    def attempts(self):
        self.db.expire_all()
        return self.db.query(models.QuizAttempt).all()

    def test_the_page_never_reveals_the_answers(self):
        page, token, questions = self.open_quiz()
        for q in questions:
            self.assertIn(escape(q.options[q.answer]), page)  # shown as an option...
            self.assertNotIn(escape(q.why), page)             # ...but no explanations until the end
        self.assertNotIn("correct", page.lower().replace("incorrect", ""))

    def test_passing_goes_on_the_record(self):
        page, token, questions = self.open_quiz()
        result = self.submit(token, [q.answer for q in questions]).text
        self.assertIn("5 of 5", result)
        self.assertIn("Passed.", result)
        self.assertIn(escape(questions[0].why), result)

        [attempt] = self.attempts()
        self.assertEqual((attempt.topic, attempt.score, attempt.passed), ("links", 5, True))
        lessons = self.client.get("/lessons").text
        self.assertIn("Quiz passed", lessons)
        self.assertIn("<strong>1</strong> of 14 topic quizzes passed", lessons)

    def test_falling_short_shows_the_answers_and_a_retry(self):
        page, token, questions = self.open_quiz()
        answers = [q.answer for q in questions]
        answers[0] = (answers[0] + 1) % 4
        answers[1] = (answers[1] + 1) % 4
        result = self.submit(token, answers).text
        self.assertIn("3 of 5", result)
        self.assertIn("Try Again", result)
        self.assertIn("Your answer:", result)
        self.assertFalse(self.attempts()[0].passed)
        self.assertIn("Best so far: 3 of 5", self.client.get("/lessons").text)

    def test_a_resubmitted_page_counts_once(self):
        page, token, questions = self.open_quiz()
        for _ in range(3):
            self.submit(token, [q.answer for q in questions])
        self.assertEqual(len(self.attempts()), 1)

    def test_tampered_or_borrowed_quizzes_are_refused(self):
        page, token, questions = self.open_quiz("links")
        cases = {
            "tampered": token[:-3] + ("abc" if not token.endswith("abc") else "xyz"),
            "other topic": token,  # submitted to a different topic
            "other person": quiz_routes._serializer().dumps({"t": "links", "s": 1, "u": 999999}),
        }
        for label, bad in cases.items():
            with self.subTest(label):
                slug = "files" if label == "other topic" else "links"
                response = self.submit(bad, [0] * 5, slug=slug)
                self.assertEqual(response.status_code, 303)
        self.assertEqual(self.attempts(), [])

    def test_an_old_quiz_page_gets_a_fresh_one(self):
        page, token, questions = self.open_quiz()
        with patch.object(quiz_routes, "QUIZ_TIME_LIMIT_SECONDS", -1):
            response = self.submit(token, [q.answer for q in questions])
        self.assertEqual(response.headers["location"], "/lessons/quiz/links?expired=1")
        self.assertEqual(self.attempts(), [])

    def test_unknown_topics_go_back_to_lessons(self):
        self.assertEqual(self.client.get("/lessons/quiz/nope").headers["location"], "/lessons")


class TrainingRecord(unittest.TestCase):

    def setUp(self):
        self.db = support.account()["db"]
        self.db.query(models.QuizAttempt).delete()
        self.membership = self.db.get(models.Membership, support.account()["membership_id"])
        self.db.commit()

    def tearDown(self):
        self.membership.role = "owner"
        self.db.commit()

    def add_member(self, name, email):
        user = support.make(self.db, models.User, name=name, email=email, password_hash="x")
        support.make(self.db, models.Membership, user_id=user.id, organization_id=support.account()["org_id"],
                     role="analyst", is_active=True)
        self.db.commit()
        return user

    def test_managers_see_who_passed_what_and_download_it(self):
        sam = self.add_member("Sam Staff", "sam.staff@example.com")
        support.make(self.db, models.QuizAttempt, organization_id=support.account()["org_id"], user_id=sam.id,
                     topic="invoice-fraud", score=5, total=5, passed=True, quiz_token="record-1")
        self.db.commit()

        client = support.signed_in_client()
        page = client.get("/lessons/record").text
        self.assertIn("Sam Staff", page)
        self.assertIn("Invoice and payment fraud", page)
        self.assertIn("1 of 14", page)

        response = client.get("/lessons/record.csv")
        self.assertIn("attachment;", response.headers["content-disposition"])
        rows = list(csv.reader(io.StringIO(response.text.lstrip(chr(0xFEFF)))))
        self.assertEqual(rows[0], ["Name", "Email", "Role", "Topic", "Passed on", "Best score"])
        self.assertIn(["Sam Staff", "sam.staff@example.com", "Analyst", "Invoice and payment fraud",
                       rows[[r[0] for r in rows].index("Sam Staff")][4], "5 of 5"], rows)
        self.assertTrue(any(r[0] == "Test Owner" and r[3] == "No quizzes passed yet" for r in rows))

    def test_names_cant_become_spreadsheet_formulas(self):
        self.add_member('=HYPERLINK("http://evil.example","Click")', "formula@example.com")
        rows = list(csv.reader(io.StringIO(support.signed_in_client().get("/lessons/record.csv").text.lstrip(chr(0xFEFF)))))
        names = [r[0] for r in rows]
        self.assertIn('\'=HYPERLINK("http://evil.example","Click")', names)

    def test_staff_cant_see_the_team_record(self):
        self.membership.role = "analyst"
        self.db.commit()
        client = support.signed_in_client()
        self.assertEqual(client.get("/lessons/record").headers["location"], "/lessons")
        self.assertEqual(client.get("/lessons/record.csv").headers["location"], "/lessons")
        self.assertNotIn("Team training record", client.get("/lessons").text)


if __name__ == "__main__":
    unittest.main()
