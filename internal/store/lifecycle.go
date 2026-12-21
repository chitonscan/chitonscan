package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// lifecycleRules are the three rules of the system design, on artefacts/ under the bucket's prefix. CheckLifecycle
// looks for them and SetLifecycle writes them, both from this table, so what one looks for is what the other makes.
// held says which day count a rule takes: the working days, or the held days.
var lifecycleRules = []struct {
	id, value, name string
	held            bool
}{
	{"chitonscan-working", "working", "tag chitonscan=working", false},
	{"chitonscan-held", "held", "tag chitonscan=held", true},
	// The backstop for an object that missed its tag: as long as the held rule, so it does not lengthen the others.
	{"chitonscan-all", "", "no tag filter", true},
}

// multipartRuleID is the rule that aborts incomplete multipart uploads. SetLifecycle writes it; CheckLifecycle does not
// look for it.
const multipartRuleID = "chitonscan-multipart"

// CheckLifecycle reads the bucket's lifecycle rules and names whichever of the system design's three is missing, or a
// working rule that expires sooner than minWorking. It only reads the configuration; the service never changes it.
func (s *Store) CheckLifecycle(ctx context.Context, minWorking time.Duration) error {
	out, err := s.c.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: &s.bucket})
	var rules []types.LifecycleRule
	var api smithy.APIError
	switch {
	case errors.As(err, &api) && api.ErrorCode() == "NoSuchLifecycleConfiguration":
		_ = s.done(nil) // the store answered: the bucket has no rules
	default:
		if err := s.done(err); err != nil {
			return fmt.Errorf("store: lifecycle: %w", err)
		}
		rules = out.Rules
	}
	return checkRules(rules, s.key("artefacts/"), minWorking)
}

// checkRules finds the three rules on prefix: tagged chitonscan=working, tagged chitonscan=held, and the prefix
// alone. Only enabled rules that expire after a number of days count.
func checkRules(rules []types.LifecycleRule, prefix string, minWorking time.Duration) error {
	days := map[string]int32{} // by tag value; "" for the prefix alone
	for _, r := range rules {
		if r.Status != types.ExpirationStatusEnabled || r.Expiration == nil || aws.ToInt32(r.Expiration.Days) <= 0 {
			continue
		}
		p, tag, ok := filterOf(r)
		if !ok || p != prefix {
			continue
		}
		if tag != "" && !strings.HasPrefix(tag, tagKey+"=") {
			continue
		}
		v := strings.TrimPrefix(tag, tagKey+"=")
		if d := aws.ToInt32(r.Expiration.Days); days[v] == 0 || d < days[v] {
			days[v] = d // where rules overlap, the shortest expiry applies
		}
	}
	var errs []error
	for _, want := range lifecycleRules {
		if days[want.value] == 0 {
			errs = append(errs, fmt.Errorf("no enabled expiry rule on %s with %s", prefix, want.name))
		}
	}
	if d := days["working"]; d > 0 && time.Duration(d)*24*time.Hour < minWorking {
		errs = append(errs, fmt.Errorf("the rule for working objects expires after %d days, sooner than a scan may "+
			"still be waiting or running (%s)", d, minWorking))
	}
	return errors.Join(errs...)
}

// filterOf reads a rule's prefix and tag ("key=value", or "" for none) in either form S3 allows: Prefix and Tag, or
// And with a prefix and one tag; a rule's legacy top-level Prefix counts as its prefix. ok is false for a filter
// this cannot express, such as one with several tags or a size condition.
func filterOf(r types.LifecycleRule) (prefix, tag string, ok bool) {
	prefix = aws.ToString(r.Prefix) //nolint:staticcheck // the legacy form, which a store may still return
	f := r.Filter
	if f == nil {
		return prefix, "", true
	}
	if f.ObjectSizeGreaterThan != nil || f.ObjectSizeLessThan != nil {
		return "", "", false
	}
	if f.Prefix != nil {
		prefix = aws.ToString(f.Prefix)
	}
	if f.Tag != nil {
		tag = aws.ToString(f.Tag.Key) + "=" + aws.ToString(f.Tag.Value)
	}
	if a := f.And; a != nil {
		if a.ObjectSizeGreaterThan != nil || a.ObjectSizeLessThan != nil || len(a.Tags) > 1 {
			return "", "", false
		}
		prefix = aws.ToString(a.Prefix)
		if len(a.Tags) == 1 {
			tag = aws.ToString(a.Tags[0].Key) + "=" + aws.ToString(a.Tags[0].Value)
		}
	}
	return prefix, tag, true
}

// SetLifecycle writes the rules CheckLifecycle looks for, and a fourth that aborts incomplete multipart uploads after 1
// day. The rules of the same IDs that are there are replaced and any other rule is kept. It reads the configuration
// again and checks it for workingDays, so a store that took the rules but changed them is an error. Only
// chitond setup bucket calls it, on a store built with the administrator's credentials: no role does.
func (s *Store) SetLifecycle(ctx context.Context, workingDays, heldDays int32) error {
	if workingDays < 1 || heldDays < workingDays {
		return fmt.Errorf("store: the working days (%d) must be at least 1 and the held days (%d) at least as many",
			workingDays, heldDays)
	}
	prefix := s.key("artefacts/")
	out, err := s.c.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: &s.bucket})
	var api smithy.APIError
	var rules []types.LifecycleRule
	switch {
	case errors.As(err, &api) && api.ErrorCode() == "NoSuchLifecycleConfiguration":
	case err != nil:
		return fmt.Errorf("store: reading the lifecycle rules: %w", err)
	default:
		for _, r := range out.Rules {
			if !ours(aws.ToString(r.ID)) {
				rules = append(rules, r)
			}
		}
	}
	for _, want := range lifecycleRules {
		days := workingDays
		if want.held {
			days = heldDays
		}
		f := &types.LifecycleRuleFilter{Prefix: aws.String(prefix)}
		if want.value != "" {
			f = &types.LifecycleRuleFilter{And: &types.LifecycleRuleAndOperator{Prefix: aws.String(prefix),
				Tags: []types.Tag{{Key: aws.String(tagKey), Value: aws.String(want.value)}}}}
		}
		rules = append(rules, types.LifecycleRule{ID: aws.String(want.id), Status: types.ExpirationStatusEnabled, Filter: f,
			Expiration: &types.LifecycleExpiration{Days: aws.Int32(days)}})
	}
	rules = append(rules, types.LifecycleRule{ID: aws.String(multipartRuleID), Status: types.ExpirationStatusEnabled,
		Filter:                         &types.LifecycleRuleFilter{Prefix: aws.String(prefix)},
		AbortIncompleteMultipartUpload: &types.AbortIncompleteMultipartUpload{DaysAfterInitiation: aws.Int32(1)}})
	_, err = s.c.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{Bucket: &s.bucket,
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{Rules: rules}})
	if err != nil {
		return fmt.Errorf("store: writing the lifecycle rules: %w", err)
	}
	return s.CheckLifecycle(ctx, time.Duration(workingDays)*24*time.Hour)
}

// ours is whether a rule ID is one of those SetLifecycle writes.
func ours(id string) bool {
	if id == multipartRuleID {
		return true
	}
	for _, r := range lifecycleRules {
		if r.id == id {
			return true
		}
	}
	return false
}
