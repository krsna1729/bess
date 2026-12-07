// SPDX-License-Identifier: BSD-3-Clause

package bess

import (
	"context"
	"errors"
	"io"

	pb "github.com/krsna1729/bess/sdk/go/controlv2"
)

// ReadResource delivers the daemon's snapshot a page at a time. Returning
// false stops reading and closes the stream. A failure does not restart the
// snapshot: the caller must discard any partial results and make a new call.
func (c *Client) ReadResource(ctx context.Context, request *pb.ReadResourceRequest, onPage func(*pb.ResourcePage) bool) error {
	ctx, cancel := context.WithTimeout(ctx, c.retry.AttemptTimeout)
	defer cancel()
	stream, err := c.control.ReadResource(ctx, request)
	if err != nil {
		return translate(err, nil)
	}
	for {
		page, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return translate(err, stream.Trailer())
		}
		c.observeEpoch(page.GetDaemonEpoch())
		if !onPage(page) {
			return nil
		}
	}
}

// ResetResources clears the named resources without reading their keys first.
// If the request supplies no epoch, it uses the client's known daemon epoch.
// Callers requesting a reader fence must check the response acknowledgement.
func (c *Client) ResetResources(ctx context.Context, request *pb.ResetResourcesRequest) (*pb.ResetResourcesResponse, error) {
	if request == nil {
		return nil, &InvalidRequestError{Message: "reset resources needs a request"}
	}
	epoch := request.GetDaemonEpoch()
	if epoch == 0 {
		var err error
		epoch, err = c.knownEpoch(ctx)
		if err != nil {
			return nil, err
		}
		request = &pb.ResetResourcesRequest{Resources: request.Resources,
			ExpectedResourceGeneration: request.ExpectedResourceGeneration, DaemonEpoch: epoch,
			WaitForReaders: request.GetWaitForReaders()}
	}
	response, err := c.pipelineCall(ctx, request, false, epoch)
	if err != nil {
		return nil, err
	}
	r := response.(*pb.ResetResourcesResponse)
	if err := c.checkEpoch(r.GetDaemonEpoch(), epoch); err != nil {
		return nil, err
	}
	return r, nil
}

// ResourceStatus reports daemon memory, workers and resource occupancy.
func (c *Client) ResourceStatus(ctx context.Context) (*pb.GetResourceStatusResponse, error) {
	response, err := c.pipelineCall(ctx, &pb.GetResourceStatusRequest{}, false, 0)
	if err != nil {
		return nil, err
	}
	return response.(*pb.GetResourceStatusResponse), nil
}
