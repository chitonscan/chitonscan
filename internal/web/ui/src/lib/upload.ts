import { ProblemError } from './http';

/** upload sends a form to ingress with the progress of the bytes going out, and answers the JSON of a 2xx. fetch cannot
 * report the progress of a request body, so this is the one place that uses XMLHttpRequest. */
export function upload<T>(path: string, form: FormData, progress: (sent: number, total: number) => void): Promise<T> {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open('POST', path);
    x.setRequestHeader('Accept', 'application/json');
    x.upload.onprogress = (e) => {
      if (e.lengthComputable) progress(e.loaded, e.total);
    };
    x.onerror = () => reject(new ProblemError(0, { title: 'The service cannot be reached', code: 'dependency_unavailable' }));
    x.onload = () => {
      let doc: unknown;
      try {
        doc = JSON.parse(x.responseText);
      } catch {
        doc = undefined;
      }
      if (x.status >= 200 && x.status < 300) resolve(doc as T);
      else reject(new ProblemError(x.status, doc as never));
    };
    x.send(form);
  });
}
