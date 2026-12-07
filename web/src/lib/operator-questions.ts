import { http } from "@/lib/api";
import { auth, refresh } from "@/lib/auth";
import { MOCK } from "@/lib/mock/enabled";

export interface OperatorQuestion {
  id: number;
  task_id: number;
  intent_id: number;
  question: string;
  attachment_name?: string;
  attachment_path?: string;
  attachment_size?: number;
  target_derived_hosts?: string[];
  status: "pending" | "answered" | "dismissed";
  answer?: string;
  answered_by?: string;
  created_at: string;
  answered_at?: string;
}

export interface AnswerOperatorQuestionResult {
  question: OperatorQuestion;
  resumed: boolean;
  intent_state: string;
}

export const operatorQuestionsApi = {
  list: (taskId: string) =>
    http<{ questions: OperatorQuestion[] }>(`/tasks/${encodeURIComponent(taskId)}/operator-questions`).then((r) =>
      Array.isArray(r?.questions) ? r.questions : [],
    ),

  answer: (taskId: string, questionId: number, answer: string, requestId?: string) =>
    http<AnswerOperatorQuestionResult>(
      `/tasks/${encodeURIComponent(taskId)}/operator-questions/${questionId}/answer`,
      {
        method: "POST",
        body: JSON.stringify({ answer, request_id: requestId ?? "" }),
      },
    ),

  dismiss: (taskId: string, questionId: number) =>
    http<{ question: OperatorQuestion }>(
      `/tasks/${encodeURIComponent(taskId)}/operator-questions/${questionId}/dismiss`,
      { method: "POST" },
    ),

  fetchAttachmentBlob: async (taskId: string, questionId: number, retried = false): Promise<Blob | null> => {
    if (MOCK) return null;
    const token = auth.getToken();
    const res = await fetch(
      `/api/tasks/${encodeURIComponent(taskId)}/operator-questions/${questionId}/attachment`,
      {
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      },
    );
    if (res.status === 401 && !retried && (await refresh())) {
      return operatorQuestionsApi.fetchAttachmentBlob(taskId, questionId, true);
    }
    if (!res.ok) return null;
    return res.blob();
  },
};
