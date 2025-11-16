import { Body, Controller, Post, Req, Res } from '@nestjs/common';
import { AuthService } from './auth.service';
import { JwtService } from '@nestjs/jwt';
import type { Response, Request } from 'express';
@Controller('auth')
export class AuthController {
    constructor(private authService: AuthService, private jwtService: JwtService) {}

  @Post('login')
  async login(@Body() body: { email: string; password: string }, @Res() res: Response) {
    const { accessToken, refreshToken } = await this.authService.login(body.email, body.password);

    // Set refresh token as HttpOnly secure cookie
    res.cookie('refreshToken', refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      path: '/api/auth/refresh',
      maxAge: 30 * 24 * 3600 * 1000,
    });

    // return access token in body
    res.json({ accessToken });
  }

  @Post('refresh')
  async refresh(@Req() req: Request, @Res() res: Response) {
    const token = req.cookies['refreshToken'];
    if (!token) return res.status(401).json({ message: 'No refresh token' });

    let payload;
    try {
      payload = await this.jwtService.verifyAsync(token, { secret: process.env.JWT_REFRESH_SECRET });
    } catch (err) {
      return res.status(401).json({ message: 'Invalid refresh token' });
    }

    const { accessToken, refreshToken } = await this.authService.refresh(payload);

    // set rotated refresh token cookie
    res.cookie('refreshToken', refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      path: '/api/auth/refresh',
      maxAge: 30 * 24 * 3600 * 1000,
    });

    res.json({ accessToken });
  }

  @Post('logout')
  async logout(@Req() req: Request, @Res() res: Response) {
    const token = req.cookies['refreshToken'];
    if (token) {
      try {
        const payload = await this.jwtService.verifyAsync(token, { secret: process.env.JWT_REFRESH_SECRET });
        await this.authService.revokeToken(payload.tid);
      } catch {} // ignore
    }
    res.clearCookie('refreshToken');
    res.status(200).json({ ok: true });
  }
}
