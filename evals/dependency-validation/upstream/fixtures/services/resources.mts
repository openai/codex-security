import { S3 } from "@aws-sdk/client-s3";
import { SQS } from "@aws-sdk/client-sqs";

const region = process.env["AWS_DEFAULT_REGION"];
export const bucket = process.env["ARCHIVE_BUCKET"]!;
export const objects = new S3({ region });
export const jobs = new SQS({ region });
const queue = await jobs.getQueueUrl({ QueueName: process.env["QUEUE_NAME"] });
export const QueueUrl = queue.QueueUrl!;
