package zhihuishu

import (
	"context"
	"encoding/json"
	"net/http"
)

const (
	studentTaskBase    = "https://kg-run-student.zhihuishu.com/student/gateway/t"
	assignmentTaskType = 1
)

type AssignmentType struct {
	TaskType   int    `json:"taskType"`
	TaskName   string `json:"taskName"`
	Count      int    `json:"count"`
	Unfinished int    `json:"unfinished"`
}

type Assignment struct {
	TaskID     protocolID `json:"id"`
	Name       string     `json:"taskName"`
	ExamID     protocolID `json:"examId"`
	ExamTestID protocolID `json:"examTestId"`
	Status     int        `json:"examStatus"`
	EndTime    string     `json:"endTime"`
	PeerReview bool       `json:"isPeerReview"`
	Required   *int       `json:"required"`
}

type AssignmentPaper struct {
	TaskID     string
	CourseID   string
	ExamID     string
	ExamTestID string
	PaperID    string
}

func (c *Client) AssignmentTypes(ctx context.Context, course AICourse) ([]AssignmentType, error) {
	var types []AssignmentType
	err := c.run(ctx, func(ctx context.Context) error {
		params, err := courseParams(course)
		if err != nil {
			return err
		}
		return c.aiRequestAt(ctx, studentTaskBase, "assignment types", "/home/query-course-task-type", params, &types)
	})
	return types, err
}

func (c *Client) Assignments(ctx context.Context, course AICourse) ([]Assignment, error) {
	var tasks []Assignment
	err := c.run(ctx, func(ctx context.Context) error {
		params := map[string]any{"courseId": course.ID, "taskType": assignmentTaskType, "taskName": "", "status": 0}
		return c.aiRequestAt(ctx, studentTaskBase, "assignment list", "/task/taskList", params, &tasks)
	})
	return tasks, err
}

func (c *Client) PullAssignmentPaper(ctx context.Context, course AICourse, task Assignment) (AssignmentPaper, error) {
	paper := AssignmentPaper{TaskID: string(task.TaskID), CourseID: course.ID, ExamID: string(task.ExamID), ExamTestID: string(task.ExamTestID)}
	if task.ExamTestID == "" {
		return paper, ErrUnexpectedResponse
	}
	err := c.run(ctx, func(ctx context.Context) error {
		params, err := courseParams(course)
		if err != nil {
			return err
		}
		params["examTestId"] = task.ExamTestID
		params["pageNumber"] = 1
		params["pageSize"] = 10
		var result struct {
			PaperID    protocolID `json:"paperId"`
			ExamTestID protocolID `json:"examTestId"`
		}
		if err := c.aiRequestAt(ctx, studentTaskBase, "assignment claim", "/task/exam/start-pull-paper", params, &result); err != nil {
			return err
		}
		if result.PaperID == "" {
			return ErrUnexpectedResponse
		}
		paper.PaperID = string(result.PaperID)
		if result.ExamTestID != "" {
			paper.ExamTestID = string(result.ExamTestID)
		}
		return nil
	})
	return paper, err
}

func (c *Client) OpenAssignment(ctx context.Context, course AICourse, paper AssignmentPaper) error {
	return c.run(ctx, func(ctx context.Context) error {
		open := map[string]any{"courseId": course.ID, "examTestId": paper.ExamTestID, "examPaperId": paper.PaperID}
		var opened bool
		if err := c.examRequest(ctx, "assignment open", http.MethodPost, "/exam/user/openExam", open, &opened); err != nil {
			return err
		}
		if !opened {
			return ErrRemoteRejected
		}
		return nil
	})
}

func (c *Client) ClaimAssignment(ctx context.Context, course AICourse, task Assignment) (AssignmentPaper, error) {
	paper, err := c.PullAssignmentPaper(ctx, course, task)
	if err != nil {
		return paper, err
	}
	if err := c.OpenAssignment(ctx, course, paper); err != nil {
		return paper, err
	}
	return paper, nil
}

func (c *Client) AssignmentQuestions(ctx context.Context, course AICourse, paper AssignmentPaper) ([]MasteryQuestion, error) {
	var questions []MasteryQuestion
	err := c.run(ctx, func(ctx context.Context) error {
		statusArgs := map[string]any{"courseId": course.ID, "examTestId": paper.ExamTestID, "examPaperId": paper.PaperID}
		var status MasteryPaperStatus
		if err := c.examRequest(ctx, "assignment status", http.MethodGet, "/exam/user/getExamTestUserInfo", statusArgs, &status); err != nil {
			return err
		}
		if status.SubmitTime != "" {
			return ErrRemoteRejected
		}
		sheetArgs := map[string]any{"examTestId": paper.ExamTestID, "examPaperId": paper.PaperID}
		var sheet masterySheet
		if err := c.examRequest(ctx, "assignment sheet", http.MethodGet, "/exam/user/getExamSheetInfo", sheetArgs, &sheet); err != nil {
			return err
		}
		for _, part := range sheet.Parts {
			for _, item := range part.Questions {
				var question MasteryQuestion
				args := map[string]any{"examTestId": paper.ExamTestID, "examPaperId": paper.PaperID, "questionId": item.ID, "version": item.Version}
				if err := c.examRequest(ctx, "assignment question", http.MethodGet, "/question/getExamQuestionInfo", args, &question); err != nil {
					return err
				}
				if question.ID != item.ID {
					return ErrUnexpectedResponse
				}
				questions = append(questions, question)
			}
		}
		if len(questions) != sheet.QuestionCount {
			return ErrUnexpectedResponse
		}
		return nil
	})
	return questions, err
}

func (c *Client) SaveAssignmentAnswer(ctx context.Context, course AICourse, paper AssignmentPaper, question MasteryQuestion, answer string) error {
	return c.run(ctx, func(ctx context.Context) error {
		params := map[string]any{"courseId": course.ID, "examTestId": paper.ExamTestID, "examPaperId": paper.PaperID,
			"recruitId": course.ID, "questionId": question.ID, "answer": answer, "dataVos": nil}
		var accepted bool
		if err := c.examRequest(ctx, "assignment save", http.MethodPost, "/answer/saveAnswer", params, &accepted); err != nil {
			return err
		}
		if !accepted {
			return ErrRemoteRejected
		}
		return nil
	})
}

func (c *Client) AssignmentProgress(ctx context.Context, course AICourse, paper AssignmentPaper) (int, int, error) {
	var answered, total int
	err := c.run(ctx, func(ctx context.Context) error {
		var sheet masterySheet
		args := map[string]any{"examTestId": paper.ExamTestID, "examPaperId": paper.PaperID}
		if err := c.examRequest(ctx, "assignment progress", http.MethodGet, "/exam/user/getExamSheetInfo", args, &sheet); err != nil {
			return err
		}
		answered, total = sheet.AnswerCount, sheet.QuestionCount
		return nil
	})
	return answered, total, err
}

func (c *Client) SubmitAssignment(ctx context.Context, course AICourse, paper AssignmentPaper) (MasteryPaperStatus, error) {
	var status MasteryPaperStatus
	err := c.run(ctx, func(ctx context.Context) error {
		params := map[string]any{"courseId": course.ID, "examTestId": paper.ExamTestID, "examPaperId": paper.PaperID}
		var sheet masterySheet
		if err := c.examRequest(ctx, "assignment verify answers", http.MethodGet, "/exam/user/getExamSheetInfo", map[string]any{"examTestId": paper.ExamTestID, "examPaperId": paper.PaperID}, &sheet); err != nil {
			return err
		}
		if sheet.AnswerCount != sheet.QuestionCount {
			return ErrRemoteRejected
		}
		var result json.RawMessage
		if err := c.examRequest(ctx, "assignment submit", http.MethodPost, "/exam/user/submit", params, &result); err != nil {
			return err
		}
		if err := c.examRequest(ctx, "assignment submitted", http.MethodGet, "/exam/user/getExamTestUserInfo", params, &status); err != nil {
			return err
		}
		if status.SubmitTime == "" {
			return ErrUnexpectedResponse
		}
		return nil
	})
	return status, err
}
