import nodemailer from 'nodemailer'
import { setting } from './settings.ts'

export const mailReady = () => Boolean(setting('smtp_host'))

/** Sends an email. Returns '' on success or a plain reason. Without a mail server the text goes to the console. */
export async function sendMail(to: string, subject: string, text: string): Promise<string> {
  if (!mailReady()) {
    console.log(`\n--- Email not sent: no mail server is set up ---\nTo: ${to}\nSubject: ${subject}\n\n${text}\n---\n`)
    return 'No mail server is set up, so the message was printed on the server console instead.'
  }
  const port = Number(setting('smtp_port')) || 587
  try {
    await nodemailer.createTransport({
      host: setting('smtp_host'), port, secure: port === 465, connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 15000,
      auth: setting('smtp_user') ? { user: setting('smtp_user'), pass: setting('smtp_pass') } : undefined,
    }).sendMail({ from: { name: setting('site_name'), address: setting('smtp_from') || setting('smtp_user') }, to, subject, text })
    return ''
  } catch (e: any) {
    console.error(`Email to ${to} failed: ${e.message}`)
    return `The mail server refused: ${e.message}`
  }
}
