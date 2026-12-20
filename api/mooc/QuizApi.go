package mooc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

// Quiz is a unit test listed in the server-visible curriculum.
type Quiz struct {
	ID        string
	Name      string
	ChapterID string
	Deadline  int64
}

// QuizInfo describes the current user's attempt for a quiz.
type QuizInfo struct {
	TID            string
	AID            string
	Name           string
	Deadline       int64
	StartTime      int64
	Duration       int
	QuestionCount  int
	UsedTryCount   int
	TotalTryCount  int
	LastSubmitTime int64
	SubmitStatus   int
}

// QuizOption is one choice of a quiz question.
type QuizOption struct {
	ID      protocolID `json:"id"`
	Content string     `json:"content"`
}

// QuizQuestion is one objective question of a quiz paper.
type QuizQuestion struct {
	ID        protocolID   `json:"id"`
	Type      int          `json:"type"`
	Score     float64      `json:"score"`
	Title     string       `json:"title"`
	PlainText string       `json:"plainTextTitle"`
	Options   []QuizOption `json:"optionDtos"`
}

// QuizPaper is the opened quiz with its raw server DTO.
type QuizPaper struct {
	TID       string
	AID       string
	Name      string
	Questions []QuizQuestion
	raw       map[string]json.RawMessage
}

// QuizAnswer is one answered question in the format the site stores.
type QuizAnswer struct {
	QID    json.Number   `json:"qid"`
	Type   int           `json:"type"`
	OptIDs []json.Number `json:"optIds"`
	Time   int64         `json:"time"`
}

// Quizzes lists unit tests from the server-visible curriculum.
func (c *MOOCClient) Quizzes(ctx context.Context, termID string) ([]Quiz, error) {
	var quizzes []Quiz
	err := c.run(ctx, func(ctx context.Context) error {
		if _, err := c.currentUser(ctx); err != nil {
			return err
		}
		var result map[string]json.RawMessage
		if err := c.formRPC(ctx, "quizzes", "web/j/courseBean.getLastLearnedMocTermDto.rpc", url.Values{"termId": {termID}}, &result); err != nil {
			return err
		}
		raw, ok := result["mocTermDto"]
		if !ok {
			return &RequestError{Operation: "quizzes schema", Kind: ErrUnexpectedResponse}
		}
		var term struct {
			Chapters []struct {
				ID    protocolID `json:"id"`
				Quizs []struct {
					ContentID protocolID `json:"contentId"`
					Name      string     `json:"name"`
					Test      *struct {
						ID       protocolID `json:"id"`
						Name     string     `json:"name"`
						Deadline *int64     `json:"deadline"`
					} `json:"test"`
				} `json:"quizs"`
			} `json:"chapters"`
		}
		if err := json.Unmarshal(raw, &term); err != nil {
			return &RequestError{Operation: "quizzes schema", Kind: ErrUnexpectedResponse}
		}
		for _, ch := range term.Chapters {
			for _, q := range ch.Quizs {
				id := string(q.ContentID)
				name := q.Name
				var deadline int64
				if q.Test != nil {
					if q.Test.ID != "" {
						id = string(q.Test.ID)
					}
					if q.Test.Name != "" {
						name = q.Test.Name
					}
					if q.Test.Deadline != nil {
						deadline = *q.Test.Deadline
					}
				}
				if id == "" {
					continue
				}
				quizzes = append(quizzes, Quiz{ID: id, Name: name, ChapterID: string(ch.ID), Deadline: deadline})
			}
		}
		return nil
	})
	return quizzes, err
}

func (c *MOOCClient) signedQuizRPC(ctx context.Context, operation, path string, payload []byte) ([]byte, error) {
	headers, err := rpcAuthHeaders(payload)
	if err != nil {
		return nil, err
	}
	token := c.csrfCookie()
	if token == "" {
		return nil, &RequestError{Operation: operation + " CSRF", Kind: ErrUnexpectedResponse}
	}
	headers.Set("edu-script-token", token)
	headers.Set("Referer", siteURL)
	target := siteURL + path + "?" + url.Values{"csrfKey": {token}}.Encode()
	return c.requestWithHeaders(ctx, operation, http.MethodPost, target, payload, true, headers)
}

// QuizInfo returns the current attempt state of a quiz.
func (c *MOOCClient) QuizInfo(ctx context.Context, tid string) (QuizInfo, error) {
	var info QuizInfo
	err := c.run(ctx, func(ctx context.Context) error {
		var err error
		info, err = c.quizInfo(ctx, tid)
		return err
	})
	return info, err
}

func (c *MOOCClient) quizInfo(ctx context.Context, tid string) (QuizInfo, error) {
	var info QuizInfo
	{
		payload, _ := json.Marshal(map[string]any{"tid": tid, "targetAid": nil, "isDraft": false})
		body, err := c.signedQuizRPC(ctx, "quiz info", "web/j/mocQuizRpcBean.getOpenQuizInfo.rpc", payload)
		if err != nil {
			return info, err
		}
		var resp struct {
			Code   *int `json:"code"`
			Result *struct {
				TID            protocolID `json:"tid"`
				AID            protocolID `json:"aid"`
				Name           string     `json:"name"`
				Deadline       int64      `json:"deadline"`
				StartTime      int64      `json:"startTime"`
				Duration       int        `json:"duration"`
				QuestionCount  int        `json:"questionCount"`
				UsedTryCount   int        `json:"usedTryCount"`
				TotalTryCount  int        `json:"totalTryCount"`
				LastSubmitTime int64      `json:"lastSubmitTime"`
				SubmitStatus   int        `json:"submitStatus"`
			} `json:"result"`
		}
		if err := decodeResponse("quiz info", body, &resp); err != nil {
			return info, err
		}
		if resp.Code == nil || *resp.Code != 0 || resp.Result == nil {
			return info, &RequestError{Operation: "quiz info", Kind: ErrRemoteRejected}
		}
		info = QuizInfo{
			TID: string(resp.Result.TID), AID: string(resp.Result.AID), Name: resp.Result.Name,
			Deadline: resp.Result.Deadline, StartTime: resp.Result.StartTime, Duration: resp.Result.Duration,
			QuestionCount: resp.Result.QuestionCount, UsedTryCount: resp.Result.UsedTryCount,
			TotalTryCount: resp.Result.TotalTryCount, LastSubmitTime: resp.Result.LastSubmitTime,
			SubmitStatus: resp.Result.SubmitStatus,
		}
		return info, nil
	}
}

// QuizPaper opens the quiz paper, starting an attempt when aid is zero.
func (c *MOOCClient) QuizPaper(ctx context.Context, tid, aid string) (*QuizPaper, error) {
	var paper *QuizPaper
	err := c.run(ctx, func(ctx context.Context) error {
		if strings.TrimSpace(aid) == "" {
			aid = "0"
		}
		payload, _ := json.Marshal(map[string]any{"tid": tid, "aid": json.Number(aid), "withStdAnswerAndAnalyse": false})
		body, err := c.signedQuizRPC(ctx, "quiz paper", "web/j/mocQuizRpcBean.getOpenQuizPaperDto.rpc", payload)
		if err != nil {
			return err
		}
		var resp struct {
			Code   *int            `json:"code"`
			Result json.RawMessage `json:"result"`
		}
		if err := decodeResponse("quiz paper", body, &resp); err != nil {
			return err
		}
		if resp.Code == nil || *resp.Code != 0 || len(resp.Result) == 0 {
			return &RequestError{Operation: "quiz paper", Kind: ErrRemoteRejected}
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(resp.Result, &raw); err != nil {
			return &RequestError{Operation: "quiz paper schema", Kind: ErrUnexpectedResponse}
		}
		p := &QuizPaper{raw: raw}
		var tid, aid protocolID
		_ = json.Unmarshal(raw["tid"], &tid)
		_ = json.Unmarshal(raw["aid"], &aid)
		p.TID, p.AID = string(tid), string(aid)
		_ = json.Unmarshal(raw["tname"], &p.Name)
		if err := json.Unmarshal(raw["objectiveQList"], &p.Questions); err != nil {
			return &RequestError{Operation: "quiz paper schema", Kind: ErrUnexpectedResponse}
		}
		paper = p
		return nil
	})
	return paper, err
}

func (c *MOOCClient) submitQuiz(ctx context.Context, operation, path string, paper *QuizPaper, answers []QuizAnswer) error {
	dto := make(map[string]any, len(paper.raw)+1)
	for k, v := range paper.raw {
		dto[k] = json.RawMessage(v)
	}
	ansJSON, err := json.Marshal(answers)
	if err != nil {
		return &RequestError{Operation: operation, Kind: ErrUnexpectedResponse}
	}
	dto["answers"] = json.RawMessage(ansJSON)
	payload, err := json.Marshal(map[string]any{"paperDto": dto, "preview": false})
	if err != nil {
		return &RequestError{Operation: operation, Kind: ErrUnexpectedResponse}
	}
	body, err := c.signedQuizRPC(ctx, operation, path, payload)
	if err != nil {
		return err
	}
	var resp struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
	}
	if err := decodeResponse(operation, body, &resp); err != nil {
		return err
	}
	if resp.Code == nil || *resp.Code != 0 {
		return &RequestError{Operation: operation, Kind: ErrRemoteRejected}
	}
	return nil
}

// SaveQuizDraft saves answers without submitting the quiz.
func (c *MOOCClient) SaveQuizDraft(ctx context.Context, paper *QuizPaper, answers []QuizAnswer) error {
	return c.run(ctx, func(ctx context.Context) error {
		return c.submitQuiz(ctx, "quiz draft", "web/j/mocQuizRpcBean.saveDraftAnswers.rpc", paper, answers)
	})
}

// SubmitQuiz submits the answers and confirms the submission through the server status.
func (c *MOOCClient) SubmitQuiz(ctx context.Context, paper *QuizPaper, answers []QuizAnswer) error {
	return c.run(ctx, func(ctx context.Context) error {
		if err := c.submitQuiz(ctx, "quiz submit", "web/j/mocQuizRpcBean.submitAnswers.rpc", paper, answers); err != nil {
			return err
		}
		info, err := c.quizInfo(ctx, paper.TID)
		if err != nil {
			return err
		}
		if info.LastSubmitTime <= 0 {
			return &RequestError{Operation: "quiz submit verify", Kind: ErrUnexpectedResponse}
		}
		return nil
	})
}
