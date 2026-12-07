package db

import (
	"testing"
)

func TestOperatorQuestionsLifecycleAndTaskScoping(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	ctx := t.Context()

	t1, err := d.CreateTask("task 1", "goal 1", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t2, err := d.CreateTask("task 2", "goal 2", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(t1.ID)
		_ = d.DeleteTask(t2.ID)
	})

	q1, err := d.CreateOperatorQuestion(ctx, &OperatorQuestion{
		TaskID:             t1.ID,
		IntentID:           101,
		Question:           "请输入验证码",
		AttachmentName:     "ask-operator-1.png",
		AttachmentPath:     "uploads/ask-operator-1.png",
		AttachmentSize:     128,
		TargetDerivedHosts: []string{"evil.example.net"},
	})
	if err != nil {
		t.Fatalf("CreateOperatorQuestion: %v", err)
	}
	if q1.Status != "pending" || q1.TaskID != t1.ID || q1.IntentID != 101 {
		t.Fatalf("unexpected created question: %+v", q1)
	}
	if len(q1.TargetDerivedHosts) != 1 || q1.TargetDerivedHosts[0] != "evil.example.net" {
		t.Fatalf("unexpected target_derived_hosts: %+v", q1.TargetDerivedHosts)
	}

	// Cross-task scoping: task2 must not see, answer, or dismiss task1's question.
	if got, err := d.GetOperatorQuestion(ctx, t2.ID, q1.ID); err != nil || got != nil {
		t.Fatalf("cross-task GetOperatorQuestion = (%+v, %v), want (nil, nil)", got, err)
	}
	if got, err := d.AnswerOperatorQuestion(ctx, t2.ID, q1.ID, "hijack", "attacker"); err != nil || got != nil {
		t.Fatalf("cross-task AnswerOperatorQuestion = (%+v, %v), want (nil, nil)", got, err)
	}
	if got, err := d.DismissOperatorQuestion(ctx, t2.ID, q1.ID, "attacker"); err != nil || got != nil {
		t.Fatalf("cross-task DismissOperatorQuestion = (%+v, %v), want (nil, nil)", got, err)
	}
	if list2, err := d.ListOperatorQuestions(ctx, t2.ID); err != nil || len(list2) != 0 {
		t.Fatalf("task2 list = (%+v, %v), want empty", list2, err)
	}

	// Count & answer on task1.
	cnt, err := d.CountPendingOperatorQuestions(ctx, t1.ID)
	if err != nil || cnt != 1 {
		t.Fatalf("pending count = (%d, %v), want 1", cnt, err)
	}
	ans, err := d.AnswerOperatorQuestion(ctx, t1.ID, q1.ID, "123456", "admin")
	if err != nil || ans == nil || ans.Status != "answered" || ans.Answer != "123456" || ans.AnsweredBy != "admin" || ans.AnsweredAt == nil {
		t.Fatalf("AnswerOperatorQuestion = (%+v, %v)", ans, err)
	}
	// Answering again is a no-op (not pending).
	if again, err := d.AnswerOperatorQuestion(ctx, t1.ID, q1.ID, "654321", "admin"); err != nil || again != nil {
		t.Fatalf("repeat answer = (%+v, %v), want (nil, nil)", again, err)
	}

	// Intent-level bulk answer and dismiss.
	q2, err := d.CreateOperatorQuestion(ctx, &OperatorQuestion{TaskID: t1.ID, IntentID: 102, Question: "OTP?"})
	if err != nil {
		t.Fatal(err)
	}
	q3, err := d.CreateOperatorQuestion(ctx, &OperatorQuestion{TaskID: t1.ID, IntentID: 103, Question: "dismiss me"})
	if err != nil {
		t.Fatal(err)
	}
	n, err := d.MarkIntentOperatorQuestionsAnswered(ctx, t1.ID, 102, "999888", "operator")
	if err != nil || n != 1 {
		t.Fatalf("MarkIntentOperatorQuestionsAnswered = (%d, %v), want 1", n, err)
	}
	got2, err := d.GetOperatorQuestion(ctx, t1.ID, q2.ID)
	if err != nil || got2 == nil || got2.Status != "answered" || got2.Answer != "999888" {
		t.Fatalf("q2 after bulk mark: %+v, %v", got2, err)
	}
	dis, err := d.DismissOperatorQuestion(ctx, t1.ID, q3.ID, "operator")
	if err != nil || dis == nil || dis.Status != "dismissed" {
		t.Fatalf("DismissOperatorQuestion = (%+v, %v)", dis, err)
	}
	if cnt, err := d.CountPendingOperatorQuestions(ctx, t1.ID); err != nil || cnt != 0 {
		t.Fatalf("pending count after resolve = (%d, %v), want 0", cnt, err)
	}

	// Cascade delete with task.
	if _, err := d.ExecContext(ctx, `DELETE FROM tasks WHERE id=$1`, t1.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := d.GetOperatorQuestion(ctx, t1.ID, q1.ID); err != nil || got != nil {
		t.Fatalf("question survived task cascade delete: %+v, %v", got, err)
	}
}
