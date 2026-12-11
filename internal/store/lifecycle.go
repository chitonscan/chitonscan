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
	for _, want := range []struct{ tag, name string }{{"working", "tag chitonscan=working"},
		{"held", "tag chitonscan=held"}, {"", "no tag filter"}} {
		if days[want.tag] == 0 {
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
